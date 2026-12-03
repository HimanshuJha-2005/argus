"""Bounded, non-blocking telemetry ring buffer preserving zero-blocking invariants."""

from __future__ import annotations

import threading
from collections import deque
from typing import Generic, TypeVar

T = TypeVar("T")

DEFAULT_BUFFER_CAPACITY = 16_384


class TelemetryBuffer(Generic[T]):
    """Fixed-capacity FIFO buffer that drops events immediately when saturated."""

    def __init__(self, capacity: int = DEFAULT_BUFFER_CAPACITY) -> None:
        if capacity <= 0 or (capacity & (capacity - 1)) != 0:
            raise ValueError(f"Ring buffer capacity must be a positive power of two: {capacity}")
        self._capacity = capacity
        self._entries: deque[T] = deque()
        self._lock = threading.Lock()
        self._published_count = 0
        self._dropped_events_total = 0

    def offer(self, event: T) -> bool:
        """Non-blocking publish; drops and increments dropped_events_total if full."""
        if event is None:
            raise ValueError("event must not be None")
        with self._lock:
            if len(self._entries) >= self._capacity:
                self._dropped_events_total += 1
                return False
            self._entries.append(event)
            self._published_count += 1
            return True

    def drain_to(self, max_elements: int) -> list[T]:
        """Drains up to max_elements in FIFO order."""
        if max_elements <= 0:
            return []
        drained: list[T] = []
        with self._lock:
            while self._entries and len(drained) < max_elements:
                drained.append(self._entries.popleft())
        return drained

    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def published_count(self) -> int:
        with self._lock:
            return self._published_count

    @property
    def dropped_events_total(self) -> int:
        with self._lock:
            return self._dropped_events_total
