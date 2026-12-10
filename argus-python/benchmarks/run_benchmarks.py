"""Reproducible local performance benchmarks for argus-python.

Measures synthetic local workloads separately from unit tests:
1. FastAPI request latency (Baseline vs Standard Sensor vs Minimal Sensor)
2. Concurrent FastAPI request latency
3. Collector-offline behavior (request isolation + circuit breaker)
4. Buffer saturation throughput & memory footprint
5. Exporter batch serialization & POST overhead
6. PayloadInspector & SchemaAccumulator latency and memory
"""

from __future__ import annotations

import asyncio
import gc
import json
import math
import platform
import statistics
import sys
import threading
import time
import tracemalloc
from importlib import metadata
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argus_python import (  # noqa: E402
    ArgusASGIMiddleware,
    CircuitBreaker,
    LoopbackExporter,
    PayloadInspector,
    PrivacyPolicy,
    SchemaAccumulator,
    TelemetryBuffer,
    TelemetryEvent,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1)
    return sorted_vals[max(0, idx)]


def _summarize_ns(samples_ns: list[int], total_wall_ns: int) -> dict[str, float]:
    ms = sorted(s / 1_000_000.0 for s in samples_ns)
    rps = (len(samples_ns) / (total_wall_ns / 1_000_000_000.0)) if total_wall_ns > 0 else 0.0
    return {
        "count": float(len(samples_ns)),
        "mean_ms": round(statistics.fmean(ms), 4),
        "p50_ms": round(_percentile(ms, 50.0), 4),
        "p95_ms": round(_percentile(ms, 95.0), 4),
        "p99_ms": round(_percentile(ms, 99.0), 4),
        "throughput_rps": round(rps, 1),
    }


def _make_fastapi_app(privacy: PrivacyPolicy | None = None, *, buffer: TelemetryBuffer | None = None, exporter: Any = None, enable_exporter: bool = False) -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/orders/{order_id}")
    async def get_order(order_id: str):
        return {"orderId": order_id, "item": "Runtime License", "price": 499.0, "status": "CONFIRMED"}

    @app.post("/api/v1/users/{user_id}", status_code=201)
    async def create_user(user_id: str, payload: dict[str, Any]):
        return {"userId": user_id, "status": "PROVISIONED", "keys": list(payload.keys())}

    if privacy is not None:
        app.add_middleware(
            ArgusASGIMiddleware,
            buffer=buffer,
            exporter=exporter,
            enable_exporter=enable_exporter,
            privacy=privacy,
        )
    return app


async def bench_fastapi_sequential(iterations: int = 1000, warmup: int = 100) -> dict[str, Any]:
    results: dict[str, Any] = {}
    configs: list[tuple[str, PrivacyPolicy | None]] = [
        ("baseline_uninstrumented", None),
        ("instrumented_standard", PrivacyPolicy.standard()),
        ("instrumented_minimal", PrivacyPolicy.minimal()),
    ]
    for label, policy in configs:
        buf = TelemetryBuffer(capacity=16_384) if policy is not None else None
        app = _make_fastapi_app(policy, buffer=buf, enable_exporter=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://bench") as client:
            for i in range(warmup):
                await client.get(f"/api/v1/orders/ord_{i}")
            if buf is not None:
                buf.clear()

            latencies: list[int] = []
            wall_start = time.perf_counter_ns()
            for i in range(iterations):
                t0 = time.perf_counter_ns()
                res = await client.get(
                    f"/api/v1/orders/ord_{i}",
                    headers={"Authorization": "Bearer synthetic-bench-token", "X-Principal-Id": "usr_1"},
                )
                latencies.append(time.perf_counter_ns() - t0)
                if res.status_code != 200:
                    raise RuntimeError(f"Unexpected status {res.status_code}")
            wall_total = time.perf_counter_ns() - wall_start
        results[label] = _summarize_ns(latencies, wall_total)

    base_p50 = results["baseline_uninstrumented"]["p50_ms"]
    base_p99 = results["baseline_uninstrumented"]["p99_ms"]
    for key in ("instrumented_standard", "instrumented_minimal"):
        results[key]["added_p50_ms"] = round(results[key]["p50_ms"] - base_p50, 4)
        results[key]["added_p99_ms"] = round(results[key]["p99_ms"] - base_p99, 4)
    return results


async def bench_concurrent(total_requests: int = 500, concurrency: int = 25) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for label, policy in [("baseline_concurrent", None), ("instrumented_concurrent", PrivacyPolicy.standard())]:
        buf = TelemetryBuffer(capacity=16_384) if policy is not None else None
        app = _make_fastapi_app(policy, buffer=buf, enable_exporter=False)
        sem = asyncio.Semaphore(concurrency)
        latencies: list[int] = []

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://bench") as client:
            async def one(idx: int) -> None:
                async with sem:
                    t0 = time.perf_counter_ns()
                    res = await client.get(f"/api/v1/orders/ord_{idx}")
                    latencies.append(time.perf_counter_ns() - t0)
                    if res.status_code != 200:
                        raise RuntimeError(f"Unexpected status {res.status_code}")

            wall_start = time.perf_counter_ns()
            await asyncio.gather(*(one(i) for i in range(total_requests)))
            wall_total = time.perf_counter_ns() - wall_start
        results[label] = _summarize_ns(latencies, wall_total)
    return results


async def bench_collector_offline(iterations: int = 500) -> dict[str, Any]:
    buf = TelemetryBuffer(capacity=16_384)
    cb = CircuitBreaker(failure_threshold=50, cooldown_seconds=60.0)

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated collector offline", request=request)

    exporter = LoopbackExporter(
        buf,
        batch_size=5,
        flush_interval_seconds=0.001,
        circuit_breaker=cb,
        transport=httpx.MockTransport(failing_handler),
    )
    app = _make_fastapi_app(PrivacyPolicy.standard(), buffer=buf, exporter=exporter, enable_exporter=True)
    latencies: list[int] = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://bench") as client:
        wall_start = time.perf_counter_ns()
        for i in range(iterations):
            t0 = time.perf_counter_ns()
            res = await client.get(f"/api/v1/orders/ord_{i}")
            latencies.append(time.perf_counter_ns() - t0)
            if res.status_code != 200:
                raise RuntimeError(f"Unexpected status {res.status_code}")
        wall_total = time.perf_counter_ns() - wall_start

    # Drain until circuit trips at 50 failures (50 * 5 = 250 events), leaving remaining events buffered
    for _ in range(60):
        if cb.in_bypass_mode:
            break
        await exporter.flush_once()

    stats = exporter.get_stats()
    await exporter.stop()
    summary = _summarize_ns(latencies, wall_total)
    summary["circuit_state_after_outage"] = stats.circuit_state
    summary["buffered_events_retained"] = buf.size()
    return summary


def bench_buffer_saturation(events_to_offer: int = 50_000) -> dict[str, Any]:
    tracemalloc.start()
    buf = TelemetryBuffer(capacity=16_384)
    sample = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{id}",
        path="/api/v1/orders/ord_1",
        response_status=200,
        duration_nanos=150_000,
        request_payload=b'{"id":"ord_1"}',
        response_payload=b'{"status":"CONFIRMED"}',
    )
    t0 = time.perf_counter_ns()
    for _ in range(events_to_offer):
        buf.offer(sample)
    elapsed_ns = time.perf_counter_ns() - t0
    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "offered": events_to_offer,
        "published": buf.published_count,
        "dropped": buf.dropped_events_total,
        "elapsed_ms": round(elapsed_ns / 1_000_000.0, 3),
        "ops_per_sec": round(events_to_offer / (elapsed_ns / 1_000_000_000.0), 1),
        "peak_traced_kib": round(peak_mem / 1024.0, 2),
        "current_traced_kib": round(current_mem / 1024.0, 2),
    }


def bench_buffer_contention_and_retention(
    threads: int = 4, per_thread: int = 10_000
) -> dict[str, Any]:
    sample = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{id}",
        path="/api/v1/orders/ord_ret",
        response_status=200,
        duration_nanos=120_000,
        request_payload=b'{"id":"ord_ret"}',
        response_payload=b'{"status":"CONFIRMED"}',
    )
    buf = TelemetryBuffer(capacity=16_384)
    for _ in range(10_000):
        buf.offer(sample)
    drain_t0 = time.perf_counter_ns()
    drained_count = 0
    while buf.size() > 0:
        drained_count += len(buf.drain_to(100))
    drain_ns = time.perf_counter_ns() - drain_t0
    drain_ops_sec = round(drained_count / max(1e-9, drain_ns / 1e9), 1)

    gc.collect()
    tracemalloc.start()
    cont_buf = TelemetryBuffer(capacity=16_384)
    barrier = threading.Barrier(threads + 1)
    stop_consumer = threading.Event()
    consumed_total = 0

    def producer() -> None:
        barrier.wait()
        for _ in range(per_thread):
            cont_buf.offer(sample)

    def consumer() -> None:
        nonlocal consumed_total
        barrier.wait()
        while not stop_consumer.is_set() or cont_buf.size() > 0:
            batch = cont_buf.drain_to(100)
            consumed_total += len(batch)
            if not batch:
                time.sleep(0)

    prod_threads = [threading.Thread(target=producer) for _ in range(threads)]
    cons_thread = threading.Thread(target=consumer)
    t0 = time.perf_counter_ns()
    for t in prod_threads:
        t.start()
    cons_thread.start()
    for t in prod_threads:
        t.join()
    stop_consumer.set()
    cons_thread.join()
    cont_ns = time.perf_counter_ns() - t0
    _, cont_peak = tracemalloc.get_traced_memory()
    gc.collect()
    after_drain_kib = round(tracemalloc.get_traced_memory()[0] / 1024.0, 2)
    cont_buf.clear()
    gc.collect()
    after_clear_kib = round(tracemalloc.get_traced_memory()[0] / 1024.0, 2)
    tracemalloc.stop()

    total_offered = threads * per_thread
    return {
        "drain_10k_ops_per_sec": drain_ops_sec,
        "contention_threads": threads,
        "contention_offered": total_offered,
        "contention_published": cont_buf.published_count,
        "contention_consumed": consumed_total,
        "contention_dropped": cont_buf.dropped_events_total,
        "contention_elapsed_ms": round(cont_ns / 1_000_000.0, 3),
        "contention_ops_per_sec": round(total_offered / max(1e-9, cont_ns / 1e9), 1),
        "contention_peak_traced_kib": round(cont_peak / 1024.0, 2),
        "retained_after_drain_kib": after_drain_kib,
        "retained_after_clear_kib": after_clear_kib,
    }


async def bench_export_overhead(total_events: int = 5000, batch_size: int = 100) -> dict[str, Any]:
    buf = TelemetryBuffer(capacity=16_384)
    sample = TelemetryEvent.create(
        http_method="POST",
        route_template="/api/v1/users/{id}",
        path="/api/v1/users/u_1",
        response_status=201,
        duration_nanos=200_000,
        request_payload=b'{"name":"Alice","role":"LEAD"}',
        response_payload=b'{"ok":true}',
    )
    for _ in range(total_events):
        buf.offer(sample)

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ingested": batch_size})

    exporter = LoopbackExporter(buf, batch_size=batch_size, transport=httpx.MockTransport(ok_handler))
    batch_latencies: list[int] = []
    wall_start = time.perf_counter_ns()
    while buf.size() > 0:
        t0 = time.perf_counter_ns()
        ok = await exporter.flush_once()
        batch_latencies.append(time.perf_counter_ns() - t0)
        if not ok:
            raise RuntimeError("Unexpected export failure in benchmark")
    wall_total = time.perf_counter_ns() - wall_start
    await exporter.stop()
    return _summarize_ns(batch_latencies, wall_total)


def bench_inspection_and_schema() -> dict[str, Any]:
    inspector = PayloadInspector()
    small_clean = b'{"userId":"usr_42","age":28,"active":true,"tags":["a","b"],"meta":{"tier":1.5}}'
    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    leaky_1kb = (
        '{"stripe":"'
        + dummy_stripe
        + '","email":"alice@startup.io","pan":"ABCDE1234F","card":"4532-0151-1283-0366","note":"'
        + ("safe " * 140)
        + '"}'
    ).encode("utf-8")
    large_64kb = ('{"items":[' + ",".join(['{"id":1,"name":"widget"}'] * 2000) + "]}").encode("utf-8")[:65_536]

    out: dict[str, Any] = {}
    for label, payload, reps in [
        ("inspect_small_clean_json", small_clean, 1000),
        ("inspect_leaky_1kb_json", leaky_1kb, 500),
        ("inspect_64kb_payload", large_64kb, 100),
    ]:
        inspector.inspect(payload)
        latencies: list[int] = []
        wall_start = time.perf_counter_ns()
        for _ in range(reps):
            t0 = time.perf_counter_ns()
            inspector.inspect(payload)
            latencies.append(time.perf_counter_ns() - t0)
        wall_total = time.perf_counter_ns() - wall_start

        tracemalloc.start()
        inspector.inspect(payload)
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        stats = _summarize_ns(latencies, wall_total)
        stats["peak_traced_kib"] = round(peak_mem / 1024.0, 2)
        out[label] = stats

    acc = SchemaAccumulator()
    schema_samples = [
        b'{"id":1,"score":10,"tags":["a"]}',
        b'{"id":2,"score":10.5,"tags":["b"],"opt":true}',
    ]
    latencies = []
    wall_start = time.perf_counter_ns()
    for i in range(1000):
        sample = schema_samples[i % 2]
        t0 = time.perf_counter_ns()
        acc.observe(sample)
        latencies.append(time.perf_counter_ns() - t0)
    wall_total = time.perf_counter_ns() - wall_start
    out["schema_accumulator_observe"] = _summarize_ns(latencies, wall_total)
    return out


async def main() -> None:
    versions = {}
    for pkg in ("fastapi", "starlette", "httpx", "pydantic", "uvicorn"):
        try:
            versions[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            versions[pkg] = "not-installed"

    report = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "dependencies": versions,
        },
        "fastapi_sequential_1000": await bench_fastapi_sequential(iterations=1000, warmup=100),
        "fastapi_concurrent_500_c25": await bench_concurrent(total_requests=500, concurrency=25),
        "collector_offline_500": await bench_collector_offline(iterations=500),
        "buffer_saturation_50000": bench_buffer_saturation(events_to_offer=50_000),
        "buffer_contention_and_retention": bench_buffer_contention_and_retention(),
        "export_overhead_5000_batches_100": await bench_export_overhead(total_events=5000, batch_size=100),
        "inspection_and_schema": bench_inspection_and_schema(),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
