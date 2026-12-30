"""Background loopback exporter and fail-safe CircuitBreaker for the local Collector."""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Literal

import httpx

from argus_python.buffer import TelemetryBuffer
from argus_python.config import DEFAULT_COLLECTOR_URL, is_loopback_url
from argus_python.telemetry import TelemetryEvent

CircuitState = Literal["CLOSED", "OPEN", "HALF_OPEN"]
_JSON_HEADERS = {"Content-Type": "application/json"}


@dataclass(frozen=True, slots=True)
class ExporterStats:
    """Operational metrics snapshot for LoopbackExporter."""

    running: bool
    circuit_state: CircuitState
    consecutive_failures: int
    exported_events_total: int
    export_failed_events_total: int
    export_batches_succeeded: int
    export_batches_failed: int
    last_error_type: str


class CircuitBreaker:
    """Trips to OPEN (BYPASS_MODE) for cooldown_seconds after consecutive export failures."""

    def __init__(
        self,
        failure_threshold: int = 50,
        cooldown_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError(f"failure_threshold must be positive: {failure_threshold}")
        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError(f"cooldown_seconds must be non-negative: {cooldown_seconds}")
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def in_bypass_mode(self) -> bool:
        return self._opened_at is not None

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def state(self) -> CircuitState:
        if self._opened_at is None:
            return "CLOSED"
        if (self._clock() - self._opened_at) >= self._cooldown_seconds:
            return "HALF_OPEN"
        return "OPEN"

    def allow_request(self) -> bool:
        return self.state != "OPEN"

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._opened_at is not None or self._consecutive_failures >= self._failure_threshold:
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
        flush_interval_seconds: float = 0.10,
        request_timeout_seconds: float = 1.0,
        circuit_breaker: CircuitBreaker | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        allow_remote_collector: bool = False,
        collector_token: str = "",
    ) -> None:
        if allow_remote_collector or not is_loopback_url(collector_url):
            raise ValueError(
                "collector_url must target loopback and remote export must stay disabled"
            )
        if batch_size <= 0:
            raise ValueError(f"batch_size must be positive: {batch_size}")
        if not math.isfinite(flush_interval_seconds) or flush_interval_seconds <= 0:
            raise ValueError(f"flush_interval_seconds must be positive: {flush_interval_seconds}")
        if not math.isfinite(request_timeout_seconds) or request_timeout_seconds <= 0:
            raise ValueError(f"request_timeout_seconds must be positive: {request_timeout_seconds}")

        self._buffer = buffer
        self._collector_url = collector_url
        self._uds_path = uds_path
        self._service_name = service_name
        self._producer_pid = os.getpid()
        self._producer_suffix = uuid.uuid4().hex[:8]
        self._producer_id = f"python-{self._producer_pid}-{self._producer_suffix}"
        self._batch_size = batch_size
        self._flush_interval_seconds = flush_interval_seconds
        self._request_timeout_seconds = request_timeout_seconds
        self._collector_token = collector_token.strip()
        self._breaker = circuit_breaker or CircuitBreaker()
        self._custom_transport = transport

        self._task: asyncio.Task[None] | None = None
        self._task_loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None
        self._flush_lock: asyncio.Lock | None = None
        self._flush_lock_loop: asyncio.AbstractEventLoop | None = None

        self._exported_events_total = 0
        self._export_failed_events_total = 0
        self._export_batches_succeeded = 0
        self._export_batches_failed = 0
        self._last_error_type = ""

    def _current_producer_id(self) -> str:
        pid = os.getpid()
        if pid != self._producer_pid:
            self._producer_pid = pid
            self._producer_suffix = uuid.uuid4().hex[:8]
            self._producer_id = f"python-{pid}-{self._producer_suffix}"
        return self._producer_id

    def _get_flush_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._flush_lock is None or self._flush_lock_loop is not loop:
            self._flush_lock = asyncio.Lock()
            self._flush_lock_loop = loop
        return self._flush_lock

    def get_stats(self) -> ExporterStats:
        running = self._task is not None and not self._task.done()
        return ExporterStats(
            running=running,
            circuit_state=self._breaker.state,
            consecutive_failures=self._breaker.consecutive_failures,
            exported_events_total=self._exported_events_total,
            export_failed_events_total=self._export_failed_events_total,
            export_batches_succeeded=self._export_batches_succeeded,
            export_batches_failed=self._export_batches_failed,
            last_error_type=self._last_error_type,
        )

    def _get_or_create_client(self) -> httpx.AsyncClient:
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if (
            self._client is not None
            and not self._client.is_closed
            and self._client_loop is loop
        ):
            return self._client

        transport = self._custom_transport
        if transport is None and self._uds_path and os.name != "nt":
            transport = httpx.AsyncHTTPTransport(uds=self._uds_path)

        self._client = httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            timeout=self._request_timeout_seconds,
        )
        self._client_loop = loop
        return self._client

    async def _close_client(self) -> None:
        if self._client is None:
            return
        client = self._client
        client_loop = self._client_loop
        self._client = None
        self._client_loop = None
        if client.is_closed:
            return
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        if client_loop is None or client_loop is current_loop:
            with contextlib.suppress(Exception):
                await client.aclose()

    def ensure_started(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        if (
            self._task is not None
            and not self._task.done()
            and self._task_loop is loop
        ):
            return

        self._task_loop = loop
        self._stop_event = asyncio.Event()
        self._task = loop.create_task(self._run_loop(), name="argus-telemetry-exporter")

    async def stop(self, *, max_shutdown_batches: int | None = None, shutdown_timeout_seconds: float = 2.0) -> None:
        deadline = time.monotonic() + max(0.25, shutdown_timeout_seconds)
        task = self._task
        if self._stop_event is not None:
            self._stop_event.set()
        try:
            if task is not None and not task.done() and self._task_loop is asyncio.get_running_loop():
                wait_s = max(0.1, min(deadline - time.monotonic(), self._request_timeout_seconds + 0.1))
                done, _ = await asyncio.wait({task}, timeout=wait_s)
                if not done:
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

            drain_batches = (
                max_shutdown_batches
                if max_shutdown_batches is not None
                else max(32, (self._buffer.capacity // self._batch_size) + 1)
            )
            for _ in range(max(0, drain_batches)):
                if self._buffer.size() == 0 or time.monotonic() >= deadline or not await self.flush_once():
                    break
        finally:
            if task is not None and not task.done() and self._task_loop is asyncio.get_running_loop():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            self._task = None
            self._task_loop = None
            await self._close_client()

    def _serialize_batch(self, batch: list[TelemetryEvent]) -> tuple[bytes | None, int, str]:
        envelope: dict[str, object] = {
            "service": self._service_name,
            "runtime": "python-asgi",
            "producer_id": self._current_producer_id(),
            "dropped_events_total": self._buffer.dropped_events_total,
            "export_failed_events_total": self._export_failed_events_total,
        }
        try:
            payload_bytes = json.dumps(
                {**envelope, "events": [event.to_wire_dict() for event in batch]},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            return payload_bytes, len(batch), ""
        except (UnicodeEncodeError, ValueError, TypeError, OverflowError) as exc:
            valid_dicts: list[dict[str, object]] = []
            failed = 0
            last_err = type(exc).__name__
            for event in batch:
                try:
                    ev_dict = event.to_wire_dict()
                    json.dumps(ev_dict, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    valid_dicts.append(ev_dict)
                except (UnicodeEncodeError, ValueError, TypeError, OverflowError) as ev_exc:
                    failed += 1
                    last_err = type(ev_exc).__name__
            if failed:
                self._export_failed_events_total += failed
            if not valid_dicts:
                return None, 0, last_err
            envelope["export_failed_events_total"] = self._export_failed_events_total
            payload_bytes = json.dumps(
                {**envelope, "events": valid_dicts},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            return payload_bytes, len(valid_dicts), ""

    async def flush_once(self) -> bool:
        async with self._get_flush_lock():
            if self._buffer.size() == 0:
                return True
            if not self._breaker.allow_request():
                return False

            batch = self._buffer.drain_to(self._batch_size, max_batch_bytes=16 * 1024 * 1024)
            if not batch:
                return True

            payload_bytes, event_count, serialize_err = self._serialize_batch(batch)
            if payload_bytes is None:
                self._export_batches_failed += 1
                self._last_error_type = serialize_err
                return False

            try:
                client = self._get_or_create_client()
                headers = dict(_JSON_HEADERS)
                if self._collector_token:
                    headers["Authorization"] = f"Bearer {self._collector_token}"
                async with client.stream(
                    "POST",
                    self._collector_url,
                    content=payload_bytes,
                    headers=headers,
                ) as response:
                    status_code = response.status_code
                    await response.aread()
                if 200 <= status_code < 300:
                    self._breaker.record_success()
                    self._exported_events_total += event_count
                    self._export_batches_succeeded += 1
                    self._last_error_type = ""
                    return True
                self._breaker.record_failure()
                self._export_failed_events_total += event_count
                self._export_batches_failed += 1
                self._last_error_type = f"http_{status_code}"
                return False
            except asyncio.CancelledError:
                self._export_failed_events_total += event_count
                self._export_batches_failed += 1
                self._last_error_type = "CancelledError"
                raise
            except Exception as exc:
                self._breaker.record_failure()
                self._export_failed_events_total += event_count
                self._export_batches_failed += 1
                self._last_error_type = type(exc).__name__
                return False

    async def _run_loop(self) -> None:
        stop_event = self._stop_event
        if stop_event is None:
            return
        while not stop_event.is_set():
            if self._buffer.size() > 0:
                ok = await self.flush_once()
                if stop_event.is_set():
                    break
                if ok and (self._buffer.size() >= self._batch_size or self._buffer.is_under_byte_pressure()):
                    await asyncio.sleep(0)
                    continue
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=self._flush_interval_seconds,
                )
            except asyncio.TimeoutError:
                continue
