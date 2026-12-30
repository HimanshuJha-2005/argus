from concurrent.futures import ThreadPoolExecutor
import pytest
from argus_python.buffer import DEFAULT_BUFFER_CAPACITY, DEFAULT_MAX_BUFFER_BYTES, TelemetryBuffer
from argus_python.telemetry import TelemetryEvent


def test_defaults_match_spec():
    assert DEFAULT_BUFFER_CAPACITY == 16_384
    assert DEFAULT_MAX_BUFFER_BYTES == 64 * 1024 * 1024


def test_capacity_must_be_positive_power_of_two():
    with pytest.raises(ValueError, match="power of two"):
        TelemetryBuffer(capacity=100)
    with pytest.raises(ValueError):
        TelemetryBuffer(capacity=0)


def test_publish_and_drain_fifo():
    buf = TelemetryBuffer(capacity=4)
    assert buf.offer("e1") is True
    assert buf.offer("e2") is True
    assert buf.size() == 2
    assert buf.published_count == 2

    drained = buf.drain_to(10)
    assert drained == ["e1", "e2"]
    assert buf.size() == 0


def test_saturated_buffer_drops_without_blocking():
    buf = TelemetryBuffer(capacity=2)
    assert buf.offer("e1") is True
    assert buf.offer("e2") is True
    assert buf.offer("e3") is False

    assert buf.dropped_events_total == 1
    assert buf.published_count == 2
    assert buf.drain_to(10) == ["e1", "e2"]


def test_byte_budget_bounds_memory_and_separates_drop_causes():
    buf = TelemetryBuffer(capacity=16, max_bytes=1024)
    ev1 = TelemetryEvent.create(
        http_method="POST",
        route_template="/a",
        path="/a",
        response_status=200,
        duration_nanos=100,
        request_payload=b"x" * 600,
    )
    ev2 = TelemetryEvent.create(
        http_method="POST",
        route_template="/b",
        path="/b",
        response_status=200,
        duration_nanos=100,
        request_payload=b"y" * 600,
    )

    assert buf.offer(ev1) is True
    assert buf.current_bytes >= 600
    assert buf.offer(ev2) is False
    assert buf.byte_budget_drops_total == 1
    assert buf.capacity_drops_total == 0
    assert buf.dropped_events_total == 1

    drained = buf.drain_to(1)
    assert drained == [ev1]
    assert buf.current_bytes == 0
    assert buf.offer(ev2) is True


def test_concurrent_producers_preserve_accounting_invariants():
    buf = TelemetryBuffer(capacity=256, max_bytes=None)
    total_per_worker = 500
    workers = 4

    def produce(worker_id: int) -> int:
        accepted = 0
        for i in range(total_per_worker):
            if buf.offer(f"{worker_id}:{i}"):
                accepted += 1
        return accepted

    with ThreadPoolExecutor(max_workers=workers) as pool:
        accepted_counts = list(pool.map(produce, range(workers)))

    total_offered = workers * total_per_worker
    total_accepted = sum(accepted_counts)
    assert buf.published_count == total_accepted
    assert buf.published_count + buf.dropped_events_total == total_offered
    drained = buf.drain_to(1000)
    assert len(drained) == total_accepted
    assert buf.size() == 0



def test_byte_budget_uses_actual_memoryview_bytes():
    buf = TelemetryBuffer(capacity=2, max_bytes=4)
    assert not buf.offer(memoryview(bytes(8)).cast("I"))
    assert buf.byte_budget_drops_total == 1


def test_offer_does_not_wait_for_item_cleanup():
    from threading import Event

    entered, release = Event(), Event()

    class SlowCleanup:
        def __del__(self):
            entered.set()
            release.wait(3)

    buf = TelemetryBuffer(capacity=2)
    buf.offer(SlowCleanup())
    with ThreadPoolExecutor(max_workers=2) as pool:
        clearing = pool.submit(buf.clear)
        try:
            assert entered.wait(2)
            accepted = pool.submit(buf.offer, b"next").result(timeout=0.5)
        finally:
            release.set()
        assert clearing.result() == 1
    assert buf.size() == int(accepted)
    assert buf.dropped_events_total == int(not accepted)


def test_buffer_estimates_utf8_bytes_and_tracks_pressure():
    from argus_python.telemetry import TelemetryEvent

    buf = TelemetryBuffer(capacity=8, max_bytes=1000)
    assert buf.is_under_byte_pressure() is False
    ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/hdr",
        path="/hdr",
        response_status=200,
        duration_nanos=1,
        request_headers={"x-emoji": "🚀" * 130},
    )
    assert buf.offer(ev) is True
    assert buf.current_bytes >= 520
    assert buf.is_under_byte_pressure() is True
    buf.drain_to(1)
    assert buf.is_under_byte_pressure() is False
