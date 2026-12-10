"""Sustained (>=10 min) multi-process local reliability and memory validation."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
from importlib import metadata
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.run_uvicorn_benchmark import (  # noqa: E402
    _find_free_port,
    _percentile,
    _spawn_uvicorn,
    _stop_proc,
    _wait_ready,
    sample_process_tree_usage,
)


async def run_sustained(
    *,
    duration_seconds: float,
    concurrency: int,
    sample_interval_seconds: float,
    cooldown_seconds: float,
    worker_delay_seconds: float,
) -> dict[str, Any]:
    collector_port = _find_free_port()
    app_port = _find_free_port()
    collector_url = f"http://127.0.0.1:{collector_port}/v1/telemetry"
    collector_base = f"http://127.0.0.1:{collector_port}"
    app_url = f"http://127.0.0.1:{app_port}"

    collector_proc = _spawn_uvicorn("argus_python.collector:app", collector_port)
    app_proc = _spawn_uvicorn(
        "benchmarks.uvicorn_bench_app:app",
        app_port,
        {
            "ARGUS_BENCH_MODE": "standard",
            "ARGUS_COLLECTOR_URL": collector_url,
        },
    )
    try:
        await _wait_ready(f"{collector_base}/health", collector_proc)
        await _wait_ready(f"{app_url}/_bench/metrics", app_proc)

        limits = httpx.Limits(
            max_connections=max(16, concurrency * 2),
            max_keepalive_connections=max(16, concurrency * 2),
        )
        control_calls = 1  # /_bench/metrics check from _wait_ready
        workload_requests = 0
        workload_failures = 0
        latencies_ns: list[int] = []
        samples_timeline: list[dict[str, Any]] = []

        async with httpx.AsyncClient(
            trust_env=False, timeout=5.0, limits=limits
        ) as client:
            # Warmup phase before starting memory/request accounting baseline
            for w_idx in range(100):
                res = await client.get(f"{app_url}/api/v1/orders/warm_{w_idx}")
                if res.status_code == 200:
                    control_calls += 1
                else:
                    control_calls += 1
            control_calls += 1  # reset_lag below
            await client.post(f"{app_url}/_bench/reset_lag")
            await asyncio.sleep(0.25)

            pre_metrics = (await client.get(f"{app_url}/_bench/metrics")).json()
            control_calls += 1
            start_app_usage = sample_process_tree_usage(app_proc.pid)
            start_collector_usage = sample_process_tree_usage(collector_proc.pid)
            peak_app_rss = start_app_usage["rss_mib"]
            peak_collector_rss = start_collector_usage["rss_mib"]

            stop_at = time.monotonic() + duration_seconds
            run_start_ns = time.perf_counter_ns()
            post_body = json.dumps({"name": "Alice Sustained", "tier": "pro"}).encode("utf-8")
            post_headers = {
                "Content-Type": "application/json",
                "X-Principal-Id": "usr_sustained",
                "X-Principal-Roles": "member",
                "Authorization": "Bearer dummy-sustained-token",
            }
            worker_counter = 0
            counter_lock = asyncio.Lock()

            async def worker() -> None:
                nonlocal workload_requests, workload_failures, worker_counter
                while time.monotonic() < stop_at:
                    async with counter_lock:
                        idx = worker_counter
                        worker_counter += 1
                    t0 = time.perf_counter_ns()
                    try:
                        if idx & 1:
                            res = await client.post(
                                f"{app_url}/api/v1/users/u_{idx % 500}",
                                content=post_body,
                                headers=post_headers,
                            )
                            expected = 201
                        else:
                            res = await client.get(f"{app_url}/api/v1/orders/ord_{idx % 500}")
                            expected = 200
                        latencies_ns.append(time.perf_counter_ns() - t0)
                        if res.status_code == expected:
                            workload_requests += 1
                        else:
                            workload_failures += 1
                    except Exception:
                        workload_failures += 1
                    if worker_delay_seconds > 0:
                        await asyncio.sleep(worker_delay_seconds)

            async def sampler() -> None:
                nonlocal control_calls, peak_app_rss, peak_collector_rss
                while time.monotonic() < stop_at:
                    await asyncio.sleep(min(sample_interval_seconds, max(0.2, stop_at - time.monotonic())))
                    app_u = sample_process_tree_usage(app_proc.pid)
                    col_u = sample_process_tree_usage(collector_proc.pid)
                    peak_app_rss = max(peak_app_rss, app_u["rss_mib"], app_u["peak_rss_mib"])
                    peak_collector_rss = max(peak_collector_rss, col_u["rss_mib"], col_u["peak_rss_mib"])
                    snap_m = (await client.get(f"{app_url}/_bench/metrics")).json()
                    control_calls += 1
                    exp = snap_m["sensor"]["exporter"]
                    buf = snap_m["sensor"]["buffer"]
                    samples_timeline.append(
                        {
                            "elapsed_s": round((time.perf_counter_ns() - run_start_ns) / 1e9, 1),
                            "completed_requests": workload_requests,
                            "request_failures": workload_failures,
                            "app_rss_mib": app_u["rss_mib"],
                            "collector_rss_mib": col_u["rss_mib"],
                            "buffer_size": buf["size"],
                            "exported_events": exp["exported_events_total"],
                            "dropped_events": snap_m["sensor"]["events_dropped_buffer"],
                            "export_failed_events": exp["export_failed_events_total"],
                            "p99_loop_lag_ms": snap_m["loop_lag"]["p99_lag_ms"],
                        }
                    )

            workers = [asyncio.create_task(worker()) for _ in range(concurrency)]
            samp_task = asyncio.create_task(sampler())
            await asyncio.gather(*workers)
            await samp_task
            active_wall_s = (time.perf_counter_ns() - run_start_ns) / 1e9

            end_app_usage = sample_process_tree_usage(app_proc.pid)
            end_collector_usage = sample_process_tree_usage(collector_proc.pid)
            peak_app_rss = max(peak_app_rss, end_app_usage["rss_mib"], end_app_usage["peak_rss_mib"])
            peak_collector_rss = max(peak_collector_rss, end_collector_usage["rss_mib"], end_collector_usage["peak_rss_mib"])

            await asyncio.sleep(cooldown_seconds)
            cooldown_app_usage = sample_process_tree_usage(app_proc.pid)
            cooldown_collector_usage = sample_process_tree_usage(collector_proc.pid)

            final_metrics = (await client.get(f"{app_url}/_bench/metrics")).json()
            control_calls += 1
            shutdown_info = (await client.post(f"{app_url}/_bench/shutdown_sensor")).json()
            # Shutdown bypasses the Runtime Sensor and is excluded from observed calls.
            # Brief yield so final HTTP POST from shutdown reaches Collector cleanly
            await asyncio.sleep(0.1)
            collector_topo = (await client.get(f"{collector_base}/v1/topology")).json()

        lat_ms = sorted(x / 1_000_000.0 for x in latencies_ns)
        pre_sensor = pre_metrics["sensor"]
        post_sensor = shutdown_info["sensor"]
        post_exp = post_sensor["exporter"]

        produced_during_run = (
            post_sensor["events_enqueued"] + post_sensor["events_dropped_buffer"]
        )
        expected_enqueued = post_sensor["events_enqueued"]
        accounted_enqueued = (
            post_exp["exported_events_total"]
            + post_exp["export_failed_events_total"]
            + post_sensor["buffer"]["size"]
        )
        collector_ingested_total = sum(
            s["request_count"] for s in collector_topo["services"]
        )

        return {
            "environment": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
                "uvicorn_version": metadata.version("uvicorn"),
                "fastapi_version": metadata.version("fastapi"),
                "httpx_version": metadata.version("httpx"),
            },
            "workload_config": {
                "duration_seconds": duration_seconds,
                "actual_active_seconds": round(active_wall_s, 2),
                "cooldown_seconds": cooldown_seconds,
                "concurrency": concurrency,
                "worker_delay_seconds": worker_delay_seconds,
            },
            "requests": {
                "completed_workload_requests": workload_requests,
                "request_failures": workload_failures,
                "control_and_warmup_requests": control_calls,
                "mean_throughput_rps": round(workload_requests / max(1e-9, active_wall_s), 2),
                "mean_ms": round(statistics.fmean(lat_ms), 3) if lat_ms else 0.0,
                "p50_ms": round(_percentile(lat_ms, 50.0), 3),
                "p95_ms": round(_percentile(lat_ms, 95.0), 3),
                "p99_ms": round(_percentile(lat_ms, 99.0), 3),
                "p99_loop_lag_ms": final_metrics["loop_lag"]["p99_lag_ms"],
                "max_loop_lag_ms": final_metrics["loop_lag"]["max_lag_ms"],
            },
            "memory_mib": {
                "app_starting_rss_mib": start_app_usage["rss_mib"],
                "app_peak_rss_mib": round(peak_app_rss, 2),
                "app_ending_rss_mib": end_app_usage["rss_mib"],
                "app_after_cooldown_rss_mib": cooldown_app_usage["rss_mib"],
                "app_net_growth_after_cooldown_mib": round(
                    cooldown_app_usage["rss_mib"] - start_app_usage["rss_mib"], 2
                ),
                "collector_starting_rss_mib": start_collector_usage["rss_mib"],
                "collector_peak_rss_mib": round(peak_collector_rss, 2),
                "collector_ending_rss_mib": end_collector_usage["rss_mib"],
                "collector_after_cooldown_rss_mib": cooldown_collector_usage["rss_mib"],
            },
            "telemetry_reconciliation": {
                "pre_run_events_enqueued": pre_sensor["events_enqueued"],
                "requests_observed_total": post_sensor["requests_observed"],
                "events_produced_total": produced_during_run,
                "events_enqueued_total": expected_enqueued,
                "events_exported_total": post_exp["exported_events_total"],
                "events_dropped_buffer": post_sensor["events_dropped_buffer"],
                "export_failed_events_total": post_exp["export_failed_events_total"],
                "events_remaining_in_buffer_after_shutdown": post_sensor["buffer"]["size"],
                "enqueued_accounting_delta": expected_enqueued - accounted_enqueued,
                "collector_ingested_total": collector_ingested_total,
                "collector_dropped_events_total": collector_topo["kpis"]["dropped_events_total"],
                "exporter_vs_collector_delta": post_exp["exported_events_total"] - collector_ingested_total,
                "circuit_state_final": post_exp["circuit_state"],
                "exporter_running_after_shutdown": post_exp["running"],
                "argus_tasks_remaining_after_shutdown": shutdown_info["argus_tasks_remaining"],
                "asyncio_task_count_after_shutdown": shutdown_info["asyncio_task_count"],
            },
            "samples_timeline": samples_timeline,
        }
    finally:
        _stop_proc(collector_proc)
        _stop_proc(app_proc)


def main() -> None:
    parser = argparse.ArgumentParser(description="Argus Python sustained local workload runner")
    parser.add_argument("--duration-seconds", type=float, default=610.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--sample-interval", type=float, default=30.0)
    parser.add_argument("--cooldown-seconds", type=float, default=15.0)
    parser.add_argument("--worker-delay-ms", type=float, default=10.0)
    args = parser.parse_args()

    result = asyncio.run(
        run_sustained(
            duration_seconds=args.duration_seconds,
            concurrency=args.concurrency,
            sample_interval_seconds=args.sample_interval,
            cooldown_seconds=args.cooldown_seconds,
            worker_delay_seconds=args.worker_delay_ms / 1000.0,
        )
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
