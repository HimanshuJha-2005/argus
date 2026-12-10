"""Multi-process Uvicorn FastAPI benchmark target application."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argus_python import ArgusASGIMiddleware, PrivacyPolicy, SensorConfig  # noqa: E402

_LOOP_INTERVAL_S = 0.01
_lag_samples_ms: list[float] = []


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1)
    return sorted_vals[max(0, idx)]


@contextlib.asynccontextmanager
async def _lifespan(app: FastAPI):
    stop_event = asyncio.Event()

    async def _probe_loop() -> None:
        while not stop_event.is_set():
            t0 = time.perf_counter_ns()
            await asyncio.sleep(_LOOP_INTERVAL_S)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            lag_ms = max(0.0, elapsed_ms - (_LOOP_INTERVAL_S * 1000.0))
            _lag_samples_ms.append(lag_ms)
            if len(_lag_samples_ms) > 5000:
                del _lag_samples_ms[:2500]

    task = asyncio.create_task(_probe_loop())
    try:
        yield
    finally:
        stop_event.set()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


class _BenchmarkSensor(ArgusASGIMiddleware):
    async def __call__(self, scope, receive, send):
        # Recording the shutdown request would enqueue an event after the final drain.
        if scope["type"] == "http" and scope["path"] == "/_bench/shutdown_sensor":
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


def create_bench_app() -> FastAPI:
    mode = os.environ.get("ARGUS_BENCH_MODE", "baseline").strip().lower()
    collector_url = os.environ.get("ARGUS_COLLECTOR_URL", "http://127.0.0.1:4319/v1/telemetry")

    app = FastAPI(title="Argus Bench Target", lifespan=_lifespan)

    @app.get("/api/v1/orders/{order_id}")
    async def get_order(order_id: str):
        return {
            "orderId": order_id,
            "item": "Enterprise Runtime License",
            "price": 499.0,
            "status": "CONFIRMED",
        }

    @app.post("/api/v1/users/{user_id}", status_code=201)
    async def create_user(user_id: str, payload: dict[str, Any]):
        return {
            "userId": user_id,
            "status": "PROVISIONED",
            "fieldCount": len(payload),
        }

    @app.post("/api/v1/compute/{item_id}")
    async def compute_digest(item_id: str, payload: dict[str, Any]):
        # Deterministic CPU-bound hashing work (~5 ms CPU in C) representing business logic
        seed = f"{item_id}:{payload.get('seed', '0')}".encode("utf-8")
        digest = hashlib.pbkdf2_hmac("sha256", seed, b"argus-bench-salt", 10000, dklen=32)
        return {"itemId": item_id, "checksum": digest.hex()[:16]}

    @app.post("/_bench/reset_lag")
    async def reset_lag():
        _lag_samples_ms.clear()
        return {"ok": True}

    def _find_sensor() -> ArgusASGIMiddleware | None:
        cur: Any = app.middleware_stack
        while cur is not None:
            if isinstance(cur, ArgusASGIMiddleware):
                return cur
            cur = getattr(cur, "app", None)
        return None

    @app.get("/_bench/metrics")
    async def bench_metrics():
        samples = sorted(_lag_samples_ms)
        lag = {
            "samples": len(samples),
            "p50_lag_ms": round(_percentile(samples, 50.0), 3),
            "p99_lag_ms": round(_percentile(samples, 99.0), 3),
            "max_lag_ms": round(samples[-1], 3) if samples else 0.0,
        }
        sensor = _find_sensor()
        sensor_health = sensor.health() if sensor is not None else None
        task_names = [t.get_name() for t in asyncio.all_tasks()]
        return {
            "mode": mode,
            "loop_lag": lag,
            "sensor": sensor_health,
            "asyncio_task_count": len(task_names),
            "argus_tasks": [n for n in task_names if "argus" in n.lower()],
        }

    @app.post("/_bench/shutdown_sensor")
    async def shutdown_sensor():
        sensor = _find_sensor()
        if sensor is not None:
            await sensor.shutdown()
        task_names = [t.get_name() for t in asyncio.all_tasks()]
        return {
            "sensor": sensor.health() if sensor is not None else None,
            "asyncio_task_count": len(task_names),
            "argus_tasks_remaining": [n for n in task_names if "argus" in n.lower()],
        }

    if mode == "baseline":
        return app

    if mode == "minimal":
        cfg = SensorConfig(
            service_name="bench-uvicorn-minimal",
            collector_url=collector_url,
            privacy=PrivacyPolicy.minimal(),
        )
    elif mode == "export_disabled":
        cfg = SensorConfig(
            service_name="bench-uvicorn-noexport",
            collector_url=collector_url,
            enable_exporter=False,
            privacy=PrivacyPolicy.standard(),
        )
    elif mode == "collector_unavailable":
        cfg = SensorConfig(
            service_name="bench-uvicorn-unavailable",
            collector_url=collector_url,
            batch_size=10,
            flush_interval_seconds=0.05,
            failure_threshold=5,
            cooldown_seconds=60.0,
            request_timeout_seconds=0.2,
            privacy=PrivacyPolicy.standard(),
        )
    elif mode == "offline_recovery":
        cfg = SensorConfig(
            service_name="bench-uvicorn-recovery",
            collector_url=collector_url,
            batch_size=10,
            flush_interval_seconds=0.02,
            failure_threshold=5,
            cooldown_seconds=1.5,
            request_timeout_seconds=0.25,
            privacy=PrivacyPolicy.standard(),
        )
    elif mode == "saturated":
        cfg = SensorConfig(
            service_name="bench-uvicorn-saturated",
            collector_url=collector_url,
            buffer_capacity=128,
            max_buffer_bytes=32_768,
            batch_size=16,
            flush_interval_seconds=0.5,
            failure_threshold=5,
            cooldown_seconds=60.0,
            request_timeout_seconds=0.2,
            privacy=PrivacyPolicy.standard(),
        )
    else:
        cfg = SensorConfig(
            service_name="bench-uvicorn-standard",
            collector_url=collector_url,
            privacy=PrivacyPolicy.standard(),
        )

    app.add_middleware(_BenchmarkSensor, config=cfg)
    return app


app = create_bench_app()
