import asyncio
import json

import httpx
import pytest

from argus_python.buffer import TelemetryBuffer
from argus_python.exporter import CircuitBreaker, LoopbackExporter
from argus_python.telemetry import TelemetryEvent


def _make_event(idx: int) -> TelemetryEvent:
    return TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{id}",
        path=f"/api/v1/orders/{idx}",
        response_status=200,
        duration_nanos=100_000 + idx,
    )


def test_exporter_enforces_loopback_by_default():
    buf = TelemetryBuffer(capacity=16)
    with pytest.raises(ValueError, match="loopback"):
        LoopbackExporter(buf, collector_url="https://remote.example.com/v1/telemetry")

    with pytest.raises(ValueError, match="loopback"):
        LoopbackExporter(
            buf,
            collector_url="http://collector.internal:4319/v1/telemetry",
            allow_remote_collector=True,
        )


@pytest.mark.asyncio
async def test_exporter_does_not_drain_buffer_while_circuit_is_open():
    now = [1000.0]
    cb = CircuitBreaker(failure_threshold=2, cooldown_seconds=60.0, clock=lambda: now[0])
    buf = TelemetryBuffer(capacity=16)
    for i in range(5):
        buf.offer(_make_event(i))

    attempts = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(json.loads(request.content.decode("utf-8")))
        if len(attempts) <= 2:
            return httpx.Response(503, json={"error": "unavailable"})
        return httpx.Response(200, json={"ingested": len(attempts[-1]["events"])})

    exporter = LoopbackExporter(
        buf,
        batch_size=2,
        circuit_breaker=cb,
        transport=httpx.MockTransport(handler),
    )

    # First two flushes fail (2 events each -> 4 failed, 1 remains in buffer)
    assert await exporter.flush_once() is False
    assert await exporter.flush_once() is False
    assert cb.in_bypass_mode is True
    assert buf.size() == 1

    # Third flush while circuit open MUST NOT drain the remaining buffered event!
    buf.offer(_make_event(99))
    assert buf.size() == 2
    assert await exporter.flush_once() is False
    assert buf.size() == 2

    # Advance past cooldown -> recovery flushes both remaining events
    now[0] += 60.0
    assert await exporter.flush_once() is True
    assert buf.size() == 0
    assert cb.in_bypass_mode is False

    stats = exporter.get_stats()
    assert stats.exported_events_total == 2
    assert stats.export_failed_events_total == 4
    await exporter.stop()


@pytest.mark.asyncio
async def test_exporter_reuses_client_and_drains_multiple_batches_on_stop():
    buf = TelemetryBuffer(capacity=512)
    for i in range(250):
        buf.offer(_make_event(i))

    received_ids = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        for ev in body["events"]:
            received_ids.append(ev["path"])
        return httpx.Response(200, json={"ingested": len(body["events"])})

    exporter = LoopbackExporter(
        buf,
        batch_size=100,
        flush_interval_seconds=0.05,
        transport=httpx.MockTransport(handler),
    )
    client_one = exporter._get_or_create_client()
    client_two = exporter._get_or_create_client()
    assert client_one is client_two

    exporter.ensure_started()
    await asyncio.sleep(0.01)
    await exporter.stop()

    assert buf.size() == 0
    assert len(received_ids) == 250
    assert exporter.get_stats().exported_events_total == 250


@pytest.mark.asyncio
async def test_exporter_recovers_after_loop_restart():
    buf = TelemetryBuffer(capacity=16)
    buf.offer(_make_event(1))

    delivered = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        delivered.extend(body["events"])
        return httpx.Response(200, json={"ingested": len(body["events"])})

    exporter = LoopbackExporter(buf, transport=httpx.MockTransport(handler))
    await exporter.flush_once()
    await exporter.stop()
    assert len(delivered) == 1

    buf.offer(_make_event(2))
    await exporter.flush_once()
    await exporter.stop()
    assert len(delivered) == 2


@pytest.mark.asyncio
async def test_cancelled_export_counts_drained_events_and_propagates():
    async def cancelled(request):
        raise asyncio.CancelledError

    buf = TelemetryBuffer(capacity=2)
    buf.offer(_make_event(1))
    exporter = LoopbackExporter(buf, transport=httpx.MockTransport(cancelled))
    with pytest.raises(asyncio.CancelledError):
        await exporter.flush_once()
    await exporter.stop()
    assert exporter.get_stats().export_failed_events_total == 1


@pytest.mark.asyncio
async def test_stop_preserves_caller_cancellation():
    started = asyncio.Event()

    async def stalled(request):
        started.set()
        await asyncio.Event().wait()

    buf = TelemetryBuffer(capacity=2)
    buf.offer(_make_event(1))
    exporter = LoopbackExporter(buf, transport=httpx.MockTransport(stalled))
    exporter.ensure_started()
    await asyncio.wait_for(started.wait(), timeout=2)
    shutdown = asyncio.create_task(exporter.stop())
    await asyncio.sleep(0)
    shutdown.cancel()
    with pytest.raises(asyncio.CancelledError):
        await shutdown
    assert not exporter.get_stats().running


@pytest.mark.asyncio
async def test_exporter_drains_backlog_without_waiting_full_interval():
    buf = TelemetryBuffer(capacity=512)
    for i in range(250):
        buf.offer(_make_event(i))

    batches = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        batches.append(len(body["events"]))
        return httpx.Response(200, json={"ingested": len(body["events"])})

    exporter = LoopbackExporter(
        buf,
        batch_size=100,
        flush_interval_seconds=10.0,
        transport=httpx.MockTransport(handler),
    )
    exporter.ensure_started()
    for _ in range(50):
        if len(batches) >= 2:
            break
        await asyncio.sleep(0.01)

    assert batches == [100, 100]
    assert buf.size() == 50
    await exporter.stop()
    assert batches == [100, 100, 50]
    assert buf.size() == 0



@pytest.mark.asyncio
async def test_encoding_failure_is_counted_and_next_batch_can_export():
    buf = TelemetryBuffer(capacity=2)
    buf.offer(TelemetryEvent.create(
        http_method="GET", route_template="/items/{id}", path="/items/\ud800",
        response_status=200, duration_nanos=1,
    ))
    buf.offer(_make_event(2))
    exporter = LoopbackExporter(
        buf, batch_size=1, transport=httpx.MockTransport(lambda request: httpx.Response(200))
    )
    try:
        assert not await exporter.flush_once()
        assert exporter.get_stats().export_failed_events_total == 1
        assert await exporter.flush_once()
        assert exporter.get_stats().exported_events_total == 1
    finally:
        await exporter.stop()


@pytest.mark.asyncio
async def test_idle_exporter_skips_flushes_and_client_allocation():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200)

    buf = TelemetryBuffer(capacity=8)
    exporter = LoopbackExporter(
        buf,
        flush_interval_seconds=0.01,
        transport=httpx.MockTransport(handler),
    )
    exporter.ensure_started()
    try:
        await asyncio.sleep(0.05)
        stats = exporter.get_stats()
        assert stats.running is True
        assert stats.exported_events_total == 0
        assert stats.export_batches_succeeded == 0
        assert exporter._client is None
        assert calls == 0
    finally:
        await exporter.stop()


@pytest.mark.asyncio
async def test_exporter_isolates_single_bad_surrogate_event_inside_multi_event_batch():
    shipped = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        shipped.extend(ev["path"] for ev in body["events"])
        return httpx.Response(200, json={"ingested": len(body["events"])})

    buf = TelemetryBuffer(capacity=16)
    buf.offer(_make_event(1))
    buf.offer(
        TelemetryEvent.create(
            http_method="GET",
            route_template="/bad",
            path="/bad/\ud800",
            response_status=200,
            duration_nanos=1,
        )
    )
    buf.offer(_make_event(2))

    exporter = LoopbackExporter(buf, batch_size=100, transport=httpx.MockTransport(handler))
    try:
        assert await exporter.flush_once() is True
        stats = exporter.get_stats()
        assert stats.exported_events_total == 2
        assert stats.export_failed_events_total == 1
        assert shipped == ["/api/v1/orders/1", "/api/v1/orders/2"]
    finally:
        await exporter.stop()


@pytest.mark.asyncio
async def test_exporter_updates_producer_id_after_fork_pid_change(monkeypatch):
    import os

    seen_producers = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_producers.append(body["producer_id"])
        return httpx.Response(200, json={"ingested": len(body["events"])})

    fake_pid = [1001]
    monkeypatch.setattr(os, "getpid", lambda: fake_pid[0])
    buf = TelemetryBuffer(capacity=8)
    exporter = LoopbackExporter(buf, transport=httpx.MockTransport(handler))
    try:
        buf.offer(_make_event(1))
        assert await exporter.flush_once() is True
        fake_pid[0] = 2002
        buf.offer(_make_event(2))
        assert await exporter.flush_once() is True
        assert len(seen_producers) == 2
        assert seen_producers[0].startswith("python-1001-")
        assert seen_producers[1].startswith("python-2002-")
    finally:
        await exporter.stop()
