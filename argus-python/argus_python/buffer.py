"""Bounded, non-waiting telemetry FIFO buffer with slot and byte-budget limits.

Producers try the mutex once and drop on contention. Consumers and snapshots
may wait for the mutex. This is not a lock-free data structure.
"""

from __future__ import annotations

import threading
from itertools import count
from collections import deque
from typing import Generic, TypeVar

T = TypeVar("T")

DEFAULT_BUFFER_CAPACITY = 16_384
DEFAULT_MAX_BUFFER_BYTES = 64 * 1024 * 1024  # 64 MiB payload cap


def _utf8_len(value: object) -> int:
    if not isinstance(value, str) or not value:
        return 0
    if value.isascii():
        return len(value)
    return len(value.encode("utf-8", errors="replace"))


def _estimate_item_bytes(item: object) -> int:
    payload_bytes = getattr(item, "payload_bytes_total", None)
    if isinstance(payload_bytes, int):
        total = max(0, payload_bytes)
        for attr in ("event_id", "http_method", "path", "route_template", "principal_id"):
            total += _utf8_len(getattr(item, attr, None))
        roles = getattr(item, "roles", None)
        if isinstance(roles, (tuple, list)):
            total += sum(_utf8_len(r) for r in roles)
        for hdr_attr in ("request_headers", "response_headers"):
            hdrs = getattr(item, hdr_attr, None)
            if isinstance(hdrs, dict):
                total += sum(_utf8_len(str(k)) + _utf8_len(str(v)) for k, v in hdrs.items())
        return total
    if isinstance(item, memoryview):
        return item.nbytes
    if isinstance(item, (bytes, bytearray)):
        return len(item)
    return 0


class TelemetryBuffer(Generic[T]):
    """Fixed-capacity, byte-bounded FIFO buffer that drops events immediately when saturated."""

    def __init__(
        self,
        capacity: int = DEFAULT_BUFFER_CAPACITY,
        *,
        max_bytes: int | None = DEFAULT_MAX_BUFFER_BYTES,
    ) -> None:
        if capacity <= 0 or (capacity & (capacity - 1)) != 0:
            raise ValueError(f"Ring buffer capacity must be a positive power of two: {capacity}")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError(f"max_bytes must be positive or None: {max_bytes}")
        self._capacity = capacity
        self._max_bytes = max_bytes
        self._entries: deque[tuple[T, int]] = deque()
        self._lock = threading.Lock()
        self._current_bytes = 0
        self._published_count = 0
        self._contention_drops = count()
        self._counter_reads = 0
        self._capacity_drops_total = 0
        self._byte_budget_drops_total = 0
        self._under_pressure = False

    def _refresh_pressure_locked(self) -> None:
        self._under_pressure = (
            self._max_bytes is not None and self._current_bytes >= (self._max_bytes // 2)
        )

    def offer(self, event: T) -> bool:
        """Non-waiting publish; drops immediately if slot capacity or byte budget is exceeded."""
        if event is None:
            raise ValueError("event must not be None")
        item_bytes = _estimate_item_bytes(event)
        if not self._lock.acquire(blocking=False):
            next(self._contention_drops)
            return False
        try:
            if len(self._entries) >= self._capacity:
                self._capacity_drops_total += 1
                return False
            if self._max_bytes is not None and (self._current_bytes + item_bytes) > self._max_bytes:
                self._byte_budget_drops_total += 1
                return False
            self._entries.append((event, item_bytes))
            self._current_bytes += item_bytes
            self._published_count += 1
            self._refresh_pressure_locked()
            return True
        finally:
            self._lock.release()

    def drain_to(self, max_elements: int, *, max_batch_bytes: int | None = None) -> list[T]:
        """Drains up to max_elements in FIFO order, optionally capping batch byte weight."""
        if max_elements <= 0:
            return []
        drained: list[T] = []
        batch_bytes = 0
        with self._lock:
            while self._entries and len(drained) < max_elements:
                _, next_bytes = self._entries[0]
                if (
                    max_batch_bytes is not None
                    and drained
                    and (batch_bytes + next_bytes) > max_batch_bytes
                ):
                    break
                item, item_bytes = self._entries.popleft()
                self._current_bytes = max(0, self._current_bytes - item_bytes)
                batch_bytes += item_bytes
                drained.append(item)
            self._refresh_pressure_locked()
        return drained

    def is_under_byte_pressure(self, *, extra_bytes: int = 0) -> bool:
        """Returns True when buffered + in-flight bytes reach at least 50% of max_bytes."""
        if self._max_bytes is None:
            return False
        if extra_bytes <= 0:
            return self._under_pressure
        return self._under_pressure or (self._current_bytes + extra_bytes) >= (self._max_bytes // 2)

    def clear(self) -> int:
        """Clears all buffered items and resets current_bytes, returning removed count."""
        with self._lock:
            removed, self._entries = self._entries, deque()
            self._current_bytes = 0
            self._under_pressure = False
        return len(removed)

    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def max_bytes(self) -> int | None:
        return self._max_bytes

    @property
    def current_bytes(self) -> int:
        with self._lock:
            return self._current_bytes

    @property
    def published_count(self) -> int:
        with self._lock:
            return self._published_count

    @property
    def capacity_drops_total(self) -> int:
        with self._lock:
            return self._capacity_drops_total

    @property
    def byte_budget_drops_total(self) -> int:
        with self._lock:
            return self._byte_budget_drops_total

    @property
    def contention_drops_total(self) -> int:
        with self._lock:
            return self._read_contention_drops()

    def _read_contention_drops(self) -> int:
        # next() is atomic on CPython. Discount the ticks used by serialized readers.
        drops = next(self._contention_drops) - self._counter_reads
        self._counter_reads += 1
        return drops

    @property
    def dropped_events_total(self) -> int:
        with self._lock:
            return self._capacity_drops_total + self._byte_budget_drops_total + self._read_contention_drops()
