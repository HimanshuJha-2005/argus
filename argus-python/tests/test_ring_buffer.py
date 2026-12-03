import pytest
from argus_python.buffer import TelemetryBuffer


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
