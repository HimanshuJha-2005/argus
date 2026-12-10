"""Reproducible multi-process FastAPI + Uvicorn performance validation harness."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import json
import math
import os
import platform
import socket
import statistics
import subprocess
import sys
import time
from importlib import metadata
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
PYTHON_EXE = sys.executable


# Windows toolhelp/kernel32/psapi bindings to walk venv launcher -> actual python child PIDs
if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)

    _TH32CS_SNAPPROCESS = 0x00000002
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _PROCESS_VM_READ = 0x0010

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    def _descendant_pids(root_pid: int) -> list[int]:
        snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap == ctypes.c_void_p(-1).value:
            return [root_pid]
        children: dict[int, list[int]] = {}
        try:
            entry = _PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32)
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                children.setdefault(entry.th32ParentProcessID, []).append(entry.th32ProcessID)
                ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            _kernel32.CloseHandle(snap)
        pids = [root_pid]
        stack = [root_pid]
        while stack:
            cur = stack.pop()
            for ch in children.get(cur, ()):
                pids.append(ch)
                stack.append(ch)
        return pids

    def sample_process_tree_usage(root_pid: int) -> dict[str, float]:
        total_cpu = 0.0
        total_rss = 0.0
        total_peak = 0.0
        for pid in _descendant_pids(root_pid):
            handle = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_VM_READ, False, pid)
            if not handle:
                continue
            try:
                creation, exit_t, kernel_t, user_t = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                if _kernel32.GetProcessTimes(
                    handle, ctypes.byref(creation), ctypes.byref(exit_t), ctypes.byref(kernel_t), ctypes.byref(user_t)
                ):
                    k = (kernel_t.dwHighDateTime << 32) | kernel_t.dwLowDateTime
                    u = (user_t.dwHighDateTime << 32) | user_t.dwLowDateTime
                    total_cpu += (k + u) / 10_000_000.0
                mem = _PROCESS_MEMORY_COUNTERS()
                mem.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
                if _psapi.GetProcessMemoryInfo(handle, ctypes.byref(mem), mem.cb):
                    total_rss += mem.WorkingSetSize / (1024.0 * 1024.0)
                    total_peak += mem.PeakWorkingSetSize / (1024.0 * 1024.0)
            finally:
                _kernel32.CloseHandle(handle)
        return {
            "cpu_sec": total_cpu,
            "rss_mib": round(total_rss, 2),
            "peak_rss_mib": round(total_peak, 2),
        }
else:
    def sample_process_tree_usage(root_pid: int) -> dict[str, float]:
        return {"cpu_sec": 0.0, "rss_mib": 0.0, "peak_rss_mib": 0.0}


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1)
    return sorted_vals[max(0, idx)]


def _spawn_uvicorn(target: str, port: int, extra_env: dict[str, str] | None = None) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [
            PYTHON_EXE,
            "-m",
            "uvicorn",
            target,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
            "--no-access-log",
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    if proc.stderr is not None:
        proc.stderr.close()


async def _wait_ready(url: str, proc: subprocess.Popen[bytes], timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    async with httpx.AsyncClient(trust_env=False, timeout=0.5) as client:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"Uvicorn exited early ({proc.returncode}): {err}")
            try:
                res = await client.get(url)
                if res.status_code == 200:
                    return
            except Exception:
                pass
            await asyncio.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for {url}")


async def _drive_workload(
    client: httpx.AsyncClient,
    base_url: str,
    *,
    workload: str,
    total_requests: int,
    concurrency: int,
    payload_bytes: int = 128,
) -> tuple[list[int], int]:
    sem = asyncio.Semaphore(concurrency)
    latencies_ns: list[int] = []
    wall_start = time.perf_counter_ns()
    body = {"name": "BenchUser", "pad": "x" * max(0, payload_bytes - 32)}

    async def one(i: int) -> None:
        async with sem:
            t0 = time.perf_counter_ns()
            if workload == "cpu":
                res = await client.post(
                    f"{base_url}/api/v1/compute/item_{i}",
                    json={"seed": f"s_{i}", "pad": "x" * 64},
                    headers={"Authorization": "Bearer synth-token", "X-Principal-Id": f"usr_{i % 5}"},
                )
                expected = 200
            elif i % 3 == 0:
                res = await client.post(
                    f"{base_url}/api/v1/users/u_{i}",
                    json=body,
                    headers={"Authorization": "Bearer synth-token", "X-Principal-Id": f"usr_{i % 5}"},
                )
                expected = 201
            else:
                res = await client.get(
                    f"{base_url}/api/v1/orders/ord_{i}",
                    headers={"Authorization": "Bearer synth-token", "X-Principal-Id": f"usr_{i % 5}"},
                )
                expected = 200
            latencies_ns.append(time.perf_counter_ns() - t0)
            if res.status_code != expected:
                raise RuntimeError(f"Unexpected status {res.status_code}")

    await asyncio.gather(*(one(i) for i in range(total_requests)))
    wall_ns = time.perf_counter_ns() - wall_start
    return latencies_ns, wall_ns


async def _run_repeated_scenario(
    mode: str,
    collector_url: str,
    *,
    workload: str = "lightweight",
    warmup: int = 200,
    rounds: int = 5,
    requests_per_round: int = 500,
    concurrency: int = 20,
) -> dict[str, Any]:
    app_port = _find_free_port()
    proc = _spawn_uvicorn(
        "benchmarks.uvicorn_bench_app:app",
        app_port,
        {"ARGUS_BENCH_MODE": mode, "ARGUS_COLLECTOR_URL": collector_url},
    )
    base_url = f"http://127.0.0.1:{app_port}"
    try:
        await _wait_ready(f"{base_url}/_bench/metrics", proc)
        limits = httpx.Limits(max_connections=concurrency + 10, max_keepalive_connections=concurrency + 10)
        async with httpx.AsyncClient(trust_env=False, timeout=10.0, limits=limits) as client:
            await _drive_workload(
                client, base_url, workload=workload, total_requests=warmup, concurrency=concurrency
            )
            await asyncio.sleep(0.1)

            round_summaries: list[dict[str, Any]] = []
            all_latencies_ms: list[float] = []
            total_wall_s = 0.0
            total_cpu_s = 0.0

            for r in range(rounds):
                await client.post(f"{base_url}/_bench/reset_lag")
                before = sample_process_tree_usage(proc.pid)
                lat_ns, wall_ns = await _drive_workload(
                    client,
                    base_url,
                    workload=workload,
                    total_requests=requests_per_round,
                    concurrency=concurrency,
                )
                metrics = (await client.get(f"{base_url}/_bench/metrics")).json()
                after = sample_process_tree_usage(proc.pid)

                wall_s = wall_ns / 1_000_000_000.0
                cpu_delta = max(0.0, after["cpu_sec"] - before["cpu_sec"])
                total_wall_s += wall_s
                total_cpu_s += cpu_delta

                ms_sorted = sorted(x / 1_000_000.0 for x in lat_ns)
                all_latencies_ms.extend(ms_sorted)
                round_summaries.append(
                    {
                        "round": r + 1,
                        "mean_ms": round(statistics.fmean(ms_sorted), 3),
                        "p50_ms": round(_percentile(ms_sorted, 50.0), 3),
                        "p95_ms": round(_percentile(ms_sorted, 95.0), 3),
                        "p99_ms": round(_percentile(ms_sorted, 99.0), 3),
                        "rps": round(requests_per_round / wall_s, 1),
                        "cpu_ms_per_req": round((cpu_delta * 1000.0) / requests_per_round, 4),
                        "rss_mib": after["rss_mib"],
                        "max_loop_lag_ms": metrics["loop_lag"]["max_lag_ms"],
                        "p99_loop_lag_ms": metrics["loop_lag"]["p99_lag_ms"],
                    }
                )

            await asyncio.sleep(0.15)
            final_metrics = (await client.get(f"{base_url}/_bench/metrics")).json()
            final_usage = sample_process_tree_usage(proc.pid)

        total_reqs = rounds * requests_per_round
        sensor = final_metrics["sensor"]
        export_rate = None
        if sensor and sensor.get("events_enqueued"):
            exp = sensor["exporter"]
            attempted = exp["exported_events_total"] + exp["export_failed_events_total"]
            export_rate = round((exp["exported_events_total"] / attempted) * 100.0, 2) if attempted else 0.0

        p50s = [r["p50_ms"] for r in round_summaries]
        p95s = [r["p95_ms"] for r in round_summaries]
        p99s = [r["p99_ms"] for r in round_summaries]
        rpss = [r["rps"] for r in round_summaries]
        cpus = [r["cpu_ms_per_req"] for r in round_summaries]

        return {
            "mode": mode,
            "workload": workload,
            "rounds": rounds,
            "total_requests": total_reqs,
            "concurrency": concurrency,
            "mean_ms": round(statistics.fmean(all_latencies_ms), 3),
            "median_p50_ms": round(statistics.median(p50s), 3),
            "median_p95_ms": round(statistics.median(p95s), 3),
            "median_p99_ms": round(statistics.median(p99s), 3),
            "p99_stdev_ms": round(statistics.stdev(p99s), 3) if rounds > 1 else 0.0,
            "p99_range_ms": [min(p99s), max(p99s)],
            "median_rps": round(statistics.median(rpss), 1),
            "rps_stdev": round(statistics.stdev(rpss), 1) if rounds > 1 else 0.0,
            "median_cpu_ms_per_req": round(statistics.median(cpus), 4),
            "cpu_stdev_ms": round(statistics.stdev(cpus), 4) if rounds > 1 else 0.0,
            "mean_cpu_ms_per_req": round((total_cpu_s * 1000.0) / total_reqs, 4),
            "rss_mib": final_usage["rss_mib"],
            "peak_rss_mib": final_usage["peak_rss_mib"],
            "median_p99_loop_lag_ms": round(statistics.median(r["p99_loop_lag_ms"] for r in round_summaries), 3),
            "max_loop_lag_ms": max(r["max_loop_lag_ms"] for r in round_summaries),
            "export_success_rate_pct": export_rate,
            "sensor": sensor,
        }
    finally:
        _stop_proc(proc)


async def _run_offline_and_recovery_scenario() -> dict[str, Any]:
    collector_port = _find_free_port()
    app_port = _find_free_port()
    collector_url = f"http://127.0.0.1:{collector_port}/v1/telemetry"
    app_url = f"http://127.0.0.1:{app_port}"

    app_proc = _spawn_uvicorn(
        "benchmarks.uvicorn_bench_app:app",
        app_port,
        {"ARGUS_BENCH_MODE": "offline_recovery", "ARGUS_COLLECTOR_URL": collector_url},
    )
    collector_proc: subprocess.Popen[bytes] | None = None
    try:
        await _wait_ready(f"{app_url}/_bench/metrics", app_proc)
        limits = httpx.Limits(max_connections=30, max_keepalive_connections=30)
        async with httpx.AsyncClient(trust_env=False, timeout=5.0, limits=limits) as client:
            await client.post(f"{app_url}/_bench/reset_lag")
            before = sample_process_tree_usage(app_proc.pid)
            lat_ns, wall_ns = await _drive_workload(
                client, app_url, workload="lightweight", total_requests=200, concurrency=20
            )
            await asyncio.sleep(0.25)
            outage_metrics = (await client.get(f"{app_url}/_bench/metrics")).json()
            after = sample_process_tree_usage(app_proc.pid)

            collector_proc = _spawn_uvicorn("argus_python.collector:app", collector_port)
            await _wait_ready(f"http://127.0.0.1:{collector_port}/health", collector_proc)
            await asyncio.sleep(1.7)
            await client.post(f"{app_url}/_bench/reset_lag")
            rec_before = sample_process_tree_usage(app_proc.pid)
            rec_lat_ns, rec_wall_ns = await _drive_workload(
                client, app_url, workload="lightweight", total_requests=200, concurrency=20
            )
            await asyncio.sleep(0.25)
            recovered_metrics = (await client.get(f"{app_url}/_bench/metrics")).json()
            rec_after = sample_process_tree_usage(app_proc.pid)
            collector_topo = (await client.get(f"http://127.0.0.1:{collector_port}/v1/topology")).json()

        ms_out = sorted(x / 1_000_000.0 for x in lat_ns)
        ms_rec = sorted(x / 1_000_000.0 for x in rec_lat_ns)
        return {
            "outage": {
                "requests": 200,
                "mean_ms": round(statistics.fmean(ms_out), 3),
                "p50_ms": round(_percentile(ms_out, 50.0), 3),
                "p95_ms": round(_percentile(ms_out, 95.0), 3),
                "p99_ms": round(_percentile(ms_out, 99.0), 3),
                "rps": round(200 / (wall_ns / 1e9), 1),
                "cpu_ms_per_req": round((max(0.0, after["cpu_sec"] - before["cpu_sec"]) * 1000.0) / 200, 4),
                "rss_mib": after["rss_mib"],
                "circuit_state": outage_metrics["sensor"]["exporter"]["circuit_state"],
                "buffered_retained": outage_metrics["sensor"]["buffer"]["size"],
                "p99_loop_lag_ms": outage_metrics["loop_lag"]["p99_lag_ms"],
                "max_loop_lag_ms": outage_metrics["loop_lag"]["max_lag_ms"],
            },
            "recovery": {
                "requests": 200,
                "mean_ms": round(statistics.fmean(ms_rec), 3),
                "p50_ms": round(_percentile(ms_rec, 50.0), 3),
                "p95_ms": round(_percentile(ms_rec, 95.0), 3),
                "p99_ms": round(_percentile(ms_rec, 99.0), 3),
                "rps": round(200 / (rec_wall_ns / 1e9), 1),
                "cpu_ms_per_req": round((max(0.0, rec_after["cpu_sec"] - rec_before["cpu_sec"]) * 1000.0) / 200, 4),
                "rss_mib": rec_after["rss_mib"],
                "circuit_state": recovered_metrics["sensor"]["exporter"]["circuit_state"],
                "exported_events": recovered_metrics["sensor"]["exporter"]["exported_events_total"],
                "failed_events": recovered_metrics["sensor"]["exporter"]["export_failed_events_total"],
                "buffer_remaining": recovered_metrics["sensor"]["buffer"]["size"],
                "p99_loop_lag_ms": recovered_metrics["loop_lag"]["p99_lag_ms"],
                "collector_total_ingested": sum(s["request_count"] for s in collector_topo["services"]),
            },
        }
    finally:
        _stop_proc(collector_proc)
        _stop_proc(app_proc)


async def _run_saturation_scenario() -> dict[str, Any]:
    dead_port = _find_free_port()
    app_port = _find_free_port()
    app_url = f"http://127.0.0.1:{app_port}"
    proc = _spawn_uvicorn(
        "benchmarks.uvicorn_bench_app:app",
        app_port,
        {"ARGUS_BENCH_MODE": "saturated", "ARGUS_COLLECTOR_URL": f"http://127.0.0.1:{dead_port}/v1/telemetry"},
    )
    try:
        await _wait_ready(f"{app_url}/_bench/metrics", proc)
        limits = httpx.Limits(max_connections=40, max_keepalive_connections=40)
        async with httpx.AsyncClient(trust_env=False, timeout=5.0, limits=limits) as client:
            await _drive_workload(client, app_url, workload="lightweight", total_requests=50, concurrency=10)
            await client.post(f"{app_url}/_bench/reset_lag")
            before = sample_process_tree_usage(proc.pid)
            lat_ns, wall_ns = await _drive_workload(
                client, app_url, workload="lightweight", total_requests=600, concurrency=30, payload_bytes=1024
            )
            metrics = (await client.get(f"{app_url}/_bench/metrics")).json()
            after = sample_process_tree_usage(proc.pid)

        ms_sorted = sorted(x / 1_000_000.0 for x in lat_ns)
        return {
            "requests": 600,
            "concurrency": 30,
            "mean_ms": round(statistics.fmean(ms_sorted), 3),
            "p50_ms": round(_percentile(ms_sorted, 50.0), 3),
            "p95_ms": round(_percentile(ms_sorted, 95.0), 3),
            "p99_ms": round(_percentile(ms_sorted, 99.0), 3),
            "rps": round(600 / (wall_ns / 1e9), 1),
            "cpu_ms_per_req": round((max(0.0, after["cpu_sec"] - before["cpu_sec"]) * 1000.0) / 600, 4),
            "rss_mib": after["rss_mib"],
            "peak_rss_mib": after["peak_rss_mib"],
            "p99_loop_lag_ms": metrics["loop_lag"]["p99_lag_ms"],
            "max_loop_lag_ms": metrics["loop_lag"]["max_lag_ms"],
            "requests_observed": metrics["sensor"]["requests_observed"],
            "events_enqueued": metrics["sensor"]["events_enqueued"],
            "events_dropped_buffer": metrics["sensor"]["events_dropped_buffer"],
        }
    finally:
        _stop_proc(proc)


def _attach_deltas(items: list[dict[str, Any]], baseline: dict[str, Any]) -> None:
    for res in items:
        res["added_p50_ms"] = round(res["median_p50_ms"] - baseline["median_p50_ms"], 3)
        res["added_p99_ms"] = round(res["median_p99_ms"] - baseline["median_p99_ms"], 3)
        if baseline["median_cpu_ms_per_req"] > 0:
            res["cpu_overhead_pct"] = round(
                ((res["median_cpu_ms_per_req"] - baseline["median_cpu_ms_per_req"]) / baseline["median_cpu_ms_per_req"])
                * 100.0,
                1,
            )


async def main() -> None:
    versions = {}
    for pkg in ("fastapi", "starlette", "httpx", "pydantic", "uvicorn"):
        try:
            versions[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            versions[pkg] = "not-installed"

    dead_port = _find_free_port()
    collector_port = _find_free_port()
    collector_url = f"http://127.0.0.1:{collector_port}/v1/telemetry"
    collector_proc = _spawn_uvicorn("argus_python.collector:app", collector_port)
    try:
        await _wait_ready(f"http://127.0.0.1:{collector_port}/health", collector_proc)

        light_base = await _run_repeated_scenario("baseline", collector_url, workload="lightweight")
        light_std = await _run_repeated_scenario("standard", collector_url, workload="lightweight")
        light_min = await _run_repeated_scenario("minimal", collector_url, workload="lightweight")
        light_noexp = await _run_repeated_scenario("export_disabled", collector_url, workload="lightweight")
        light_unavail = await _run_repeated_scenario(
            "collector_unavailable", f"http://127.0.0.1:{dead_port}/v1/telemetry", workload="lightweight"
        )
        _attach_deltas([light_std, light_min, light_noexp, light_unavail], light_base)

        cpu_base = await _run_repeated_scenario(
            "baseline", collector_url, workload="cpu", warmup=100, rounds=5, requests_per_round=300, concurrency=10
        )
        cpu_std = await _run_repeated_scenario(
            "standard", collector_url, workload="cpu", warmup=100, rounds=5, requests_per_round=300, concurrency=10
        )
        cpu_min = await _run_repeated_scenario(
            "minimal", collector_url, workload="cpu", warmup=100, rounds=5, requests_per_round=300, concurrency=10
        )
        cpu_noexp = await _run_repeated_scenario(
            "export_disabled", collector_url, workload="cpu", warmup=100, rounds=5, requests_per_round=300, concurrency=10
        )
        _attach_deltas([cpu_std, cpu_min, cpu_noexp], cpu_base)

        collector_usage = sample_process_tree_usage(collector_proc.pid)
        async with httpx.AsyncClient(trust_env=False, timeout=2.0) as client:
            collector_topo = (await client.get(f"http://127.0.0.1:{collector_port}/v1/topology")).json()
    finally:
        _stop_proc(collector_proc)

    offline_recovery = await _run_offline_and_recovery_scenario()
    saturation = await _run_saturation_scenario()

    output = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "dependencies": versions,
        },
        "lightweight_workload": {
            "baseline": light_base,
            "standard": light_std,
            "minimal": light_min,
            "export_disabled": light_noexp,
            "collector_unavailable": light_unavail,
        },
        "cpu_consuming_workload": {
            "baseline": cpu_base,
            "standard": cpu_std,
            "minimal": cpu_min,
            "export_disabled": cpu_noexp,
        },
        "collector_process_during_runs": {
            "rss_mib": collector_usage["rss_mib"],
            "peak_rss_mib": collector_usage["peak_rss_mib"],
            "cpu_sec": round(collector_usage["cpu_sec"], 4),
            "total_ingested_requests": sum(s["request_count"] for s in collector_topo["services"]),
            "dropped_events_total": collector_topo["kpis"]["dropped_events_total"],
        },
        "offline_and_recovery": offline_recovery,
        "buffer_saturation": saturation,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
