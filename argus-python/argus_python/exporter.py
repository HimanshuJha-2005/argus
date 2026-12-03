"""Background loopback exporter and fail-safe CircuitBreaker for the local Collector."""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Callable

import httpx

from argus_python.buffer import TelemetryBuffer
from argus_python.telemetry import TelemetryEvent

DEFAULT_COLLECTOR_URL = "http://127.0.0.1:4319/v1/telemetry"


class CircuitBreaker:
    """Trips to BYPASS_MODE for cooldown_seconds after consecutive export failures."""

    def __init__(
        self,
        failure_threshold: int = 50,
        cooldown_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def in_bypass_mode(self) -> bool:
        return self._opened_at is not None

    def allow_request(self) -> bool:
        if self._opened_at is None:
            return True
        if (self._clock() - self._opened_at) >= self._cooldown_seconds:
            return True
        return False

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold and self._opened_at is None:
            self._opened_at = self._clock()


class LoopbackExporter:
    """Periodically batches TelemetryEvents from TelemetryBuffer to the local Collector."""

    def __init__(
        self,
        buffer: TelemetryBuffer[TelemetryEvent],
        *,
        collector_url: str = DEFAULT_COLLECTOR_URL,
        uds_path: str | None = None,
        service_name: str = "argus-python-service",
        batch_size: int = 100,
        flush_interval_seconds: float = 0.01,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._buffer = buffer
        self._collector_url = collector_url
        self._uds_path = uds_path
        self._service_name = service_name
        self._batch_size = batch_size
        self._flush_interval_seconds = flush_interval_seconds
        self._breaker = circuit_breaker or CircuitBreaker()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    def ensure_started(self) -> None:
        if self._task is not None and not self._task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._stop_event.clear()
        self._task = loop.create_task(self._run_loop(), name="argus-telemetry-exporter")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        await self.flush_once()

    async def flush_once(self) -> bool:
        batch = self._buffer.drain_to(self._batch_size)
        if not batch:
            return True
        if not self._breaker.allow_request():
            return False

        payload = {
            "service": self._service_name,
            "runtime": "python-asgi",
            "dropped_events_total": self._buffer.dropped_events_total,
            "events": [event.to_wire_dict() for event in batch],
        }
        try:
            transport = (
                httpx.AsyncHTTPTransport(uds=self._uds_path)
                if self._uds_path
                else None
            )
            async with httpx.AsyncClient(transport=transport, timeout=1.0) as client:
                response = await client.post(self._collector_url, json=payload)
                if 200 <= response.status_code < 300:
                    self._breaker.record_success()
                    return True
                self._breaker.record_failure()
                return False
        except Exception:
            self._breaker.record_failure()
            return False

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            await self.flush_once()
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._flush_interval_seconds,
                )
            except asyncio.TimeoutError:
                continue
