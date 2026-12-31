"""Reproducible Java 21 / Spring Boot 3 overhead benchmark for argus-agent."""

from __future__ import annotations

import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
PYTHON_EXE = ROOT / "argus-python" / ".venv" / "Scripts" / "python.exe"
AGENT_JAR = ROOT / "argus-agent" / "target" / "argus-agent-0.1.0-SNAPSHOT.jar"
SAMPLE_JAR = ROOT / "argus-sample" / "target" / "argus-sample-0.1.0-SNAPSHOT.jar"

WARMUP_REQUESTS = 200
BENCH_REQUESTS = 2000


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            r = httpx.get(url, timeout=1.0, trust_env=False)
            if r.status_code < 500:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"Service did not become ready at {url}")


def _run_workload(base_url: str) -> dict[str, float]:
    latencies_ms: list[float] = []
    with httpx.Client(base_url=base_url, timeout=5.0, trust_env=False) as client:
        for i in range(WARMUP_REQUESTS):
            if i % 2 == 0:
                client.get(f"/api/v1/orders/ord_{i}")
            else:
                client.post(f"/api/v1/users/usr_{i}", json={"name": "Bench", "role": "TEST"})

        t0 = time.perf_counter()
        for i in range(BENCH_REQUESTS):
            req_start = time.perf_counter_ns()
            if i % 2 == 0:
                r = client.get(f"/api/v1/orders/ord_{i}")
                assert r.status_code == 200
            else:
                r = client.post(f"/api/v1/users/usr_{i}", json={"name": "Bench", "role": "TEST"})
                assert r.status_code == 201
            latencies_ms.append((time.perf_counter_ns() - req_start) / 1_000_000.0)
        elapsed_s = time.perf_counter() - t0

    latencies_ms.sort()
    return {
        "mean_ms": statistics.mean(latencies_ms),
        "p50_ms": latencies_ms[int(len(latencies_ms) * 0.50)],
        "p95_ms": latencies_ms[int(len(latencies_ms) * 0.95)],
        "p99_ms": latencies_ms[int(len(latencies_ms) * 0.99)],
        "rps": BENCH_REQUESTS / elapsed_s,
    }


def _bench_mode(with_agent: bool, collector_port: int | None = None) -> tuple[dict[str, float], dict | None]:
    app_port = _free_port()
    cmd = ["java"]
    if with_agent:
        cmd.extend([
            f"-javaagent:{AGENT_JAR}",
            f"-Dargus.collector.url=http://127.0.0.1:{collector_port}/v1/telemetry",
            "-Dargus.service.name=argus-sample-bench",
        ])
    cmd.extend(["-jar", str(SAMPLE_JAR), f"--server.port={app_port}"])

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_ready(f"http://127.0.0.1:{app_port}/api/v1/orders/warmup")
        stats = _run_workload(f"http://127.0.0.1:{app_port}")
        topo = None
        if with_agent and collector_port is not None:
            time.sleep(1.5)
            topo = httpx.get(f"http://127.0.0.1:{collector_port}/v1/topology", timeout=2.0, trust_env=False).json()
        return stats, topo
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    if not AGENT_JAR.exists() or not SAMPLE_JAR.exists():
        print("Missing JARs. Run: mvn package -DskipTests", file=sys.stderr)
        return 1

    print("1/2 Running Spring Boot baseline (no -javaagent)...")
    baseline, _ = _bench_mode(with_agent=False)
    print(f"    Baseline: p50={baseline['p50_ms']:.3f}ms p95={baseline['p95_ms']:.3f}ms p99={baseline['p99_ms']:.3f}ms RPS={baseline['rps']:.1f}")

    collector_port = _free_port()
    collector_proc = subprocess.Popen(
        [
            str(PYTHON_EXE),
            "-m",
            "uvicorn",
            "argus_python.collector:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(collector_port),
        ],
        cwd=str(ROOT / "argus-python"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_ready(f"http://127.0.0.1:{collector_port}/health")
        print("2/2 Running Spring Boot with -javaagent:argus-agent.jar + Collector...")
        instrumented, topo = _bench_mode(with_agent=True, collector_port=collector_port)
        print(
            f"    With Agent: p50={instrumented['p50_ms']:.3f}ms p95={instrumented['p95_ms']:.3f}ms "
            f"p99={instrumented['p99_ms']:.3f}ms RPS={instrumented['rps']:.1f}"
        )
        print(
            f"    Delta: p50={instrumented['p50_ms'] - baseline['p50_ms']:+.3f}ms "
            f"p99={instrumented['p99_ms'] - baseline['p99_ms']:+.3f}ms"
        )
        if topo:
            kpis = topo["kpis"]
            print(
                f"    Collector KPIs: endpoints={kpis['active_endpoints']} "
                f"dropped={kpis['dropped_events_total']} sensor_p99={kpis['p99_ms']}ms"
            )
    finally:
        collector_proc.terminate()
        collector_proc.wait(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
