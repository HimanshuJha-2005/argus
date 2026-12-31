package io.argus.core.ringbuffer;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;
import java.util.function.ToIntFunction;

/**
 * High-performance lock-free ring buffer for in-process telemetry events.
 *
 * Concurrency Characteristics:
 * - Multi-Producer: Lock-free CAS on write sequence (tail).
 * - Single-Consumer guard: Non-blocking CAS prevents concurrent drainTo corruption.
 * - Zero-Blocking Invariant: If saturated, drops incoming events via atomic counter,
 *   guaranteeing user request threads are never blocked or delayed.
 *
 * @param <T> event type
 */
final class LockFreeRingBuffer<T> implements TelemetryRingBuffer<T> {

    private final int capacity;
    private final int mask;
    private final long maxBytes;
    private final ToIntFunction<T> weightEstimator;
    private final AtomicReferenceArray<T> entries;
    private final AtomicIntegerArray entryWeights;

    private final AtomicLong tail = new AtomicLong(0);
    private final AtomicLong head = new AtomicLong(0);
    private final AtomicLong currentBytes = new AtomicLong(0);
    private final AtomicBoolean draining = new AtomicBoolean(false);

    private final LongAdder publishedCount = new LongAdder();
    private final LongAdder droppedCount = new LongAdder();

    LockFreeRingBuffer(int capacity) {
        this(capacity, -1L, e -> 0);
    }

    LockFreeRingBuffer(int capacity, long maxBytes, ToIntFunction<T> weightEstimator) {
        if (capacity <= 0 || (capacity & (capacity - 1)) != 0) {
            throw new IllegalArgumentException("Ring buffer capacity must be a positive power of two: " + capacity);
        }
        this.capacity = capacity;
        this.mask = capacity - 1;
        this.maxBytes = maxBytes;
        this.weightEstimator = weightEstimator != null ? weightEstimator : e -> 0;
        this.entries = new AtomicReferenceArray<>(capacity);
        this.entryWeights = new AtomicIntegerArray(capacity);
    }

    @Override
    public boolean offer(T event) {
        if (event == null) {
            throw new IllegalArgumentException("event must not be null");
        }

        int weight = Math.max(0, weightEstimator.applyAsInt(event));
        if (maxBytes > 0 && weight > maxBytes) {
            droppedCount.increment();
            return false;
        }
        long currentTail = tail.get();
        if (currentTail - head.get() >= capacity) {
            droppedCount.increment();
            return false;
        }
        if (maxBytes > 0 && weight > 0) {
            while (true) {
                long curBytes = currentBytes.get();
                if (curBytes > maxBytes - weight) {
                    droppedCount.increment();
                    return false;
                }
                if (currentBytes.compareAndSet(curBytes, curBytes + weight)) {
                    break;
                }
            }
        }

        while (true) {
            currentTail = tail.get();
            long currentHead = head.get();
            long currentSize = currentTail - currentHead;

            if (currentSize >= capacity) {
                // Buffer is saturated: release reserved bytes and drop without blocking
                if (maxBytes > 0 && weight > 0) {
                    currentBytes.addAndGet(-weight);
                }
                droppedCount.increment();
                return false;
            }

            if (tail.compareAndSet(currentTail, currentTail + 1)) {
                int index = (int) (currentTail & mask);
                entryWeights.set(index, weight);
                entries.set(index, event);
                publishedCount.increment();
                return true;
            }
            // CAS contention: retry loop
        }
    }

    @Override
    public int drainTo(Consumer<T> consumer, int maxElements) {
        return drainTo(consumer, maxElements, -1L);
    }

    @Override
    public int drainTo(Consumer<T> consumer, int maxElements, long maxBatchBytes) {
        if (consumer == null) {
            throw new IllegalArgumentException("consumer must not be null");
        }
        if (maxElements <= 0) {
            return 0;
        }

        if (!draining.compareAndSet(false, true)) {
            return 0;
        }
        try {
            int drained = 0;
            long batchBytes = 0L;
            while (drained < maxElements) {
                long currentHead = head.get();
                long currentTail = tail.get();

                if (currentHead >= currentTail) {
                    break; // Buffer is empty
                }

                int index = (int) (currentHead & mask);
                T item = entries.get(index);
                for (int spin = 0; spin < 64 && item == null; spin++) {
                    Thread.onSpinWait();
                    item = entries.get(index);
                }
                if (item == null) {
                    // Producer claimed slot but has not completed volatile set yet
                    break;
                }

                int weight = entryWeights.get(index);
                if (maxBatchBytes > 0L && drained > 0 && (batchBytes + weight) > maxBatchBytes) {
                    break;
                }
                entryWeights.set(index, 0);
                // Clear entry to avoid memory retention and advance read cursor
                entries.set(index, null);
                head.lazySet(currentHead + 1);
                if (maxBytes > 0 && weight > 0) {
                    currentBytes.addAndGet(-weight);
                }
                batchBytes += Math.max(0, weight);
                consumer.accept(item);
                drained++;
            }
            return drained;
        } finally {
            draining.set(false);
        }
    }

    @Override
    public int size() {
        long currentSize = tail.get() - head.get();
        if (currentSize < 0) return 0;
        if (currentSize > capacity) return capacity;
        return (int) currentSize;
    }

    @Override
    public int capacity() {
        return capacity;
    }

    @Override
    public long publishedCount() {
        return publishedCount.sum();
    }

    @Override
    public long droppedCount() {
        return droppedCount.sum();
    }

    @Override
    public long currentBytes() {
        return currentBytes.get();
    }

    @Override
    public long maxBytes() {
        return maxBytes;
    }
}
