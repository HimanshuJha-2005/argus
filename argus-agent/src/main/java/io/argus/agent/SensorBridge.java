package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fast in-process bridge between injected ByteBuddy advice bytecode and the core telemetry pipeline.
 * All methods are lock-free and thread-safe.
 */
public final class SensorBridge {

    private static volatile TelemetryRingBuffer<CapturedTransaction> ringBuffer;
    private static final AtomicLong inFlightCaptureBytes = new AtomicLong(0L);

    private SensorBridge() {}

    public static void registerRingBuffer(TelemetryRingBuffer<CapturedTransaction> buffer) {
        ringBuffer = buffer;
    }

    public static TelemetryRingBuffer<CapturedTransaction> getRingBuffer() {
        return ringBuffer;
    }

    public static void reserveCaptureBytes(int delta) {
        if (delta > 0) {
            inFlightCaptureBytes.addAndGet(delta);
        }
    }

    public static void releaseCaptureBytes(int delta) {
        if (delta <= 0) {
            return;
        }
        while (true) {
            long cur = inFlightCaptureBytes.get();
            long next = Math.max(0L, cur - delta);
            if (inFlightCaptureBytes.compareAndSet(cur, next)) {
                return;
            }
        }
    }

    /**
     * Adaptive L1/L2 capture limit: allows 2 MB L2 burst below 50% byte pressure
     * (including in-flight reservations), stepping down to 256 KB L1 under pressure.
     */
    public static int activePayloadLimitBytes() {
        TelemetryRingBuffer<CapturedTransaction> buffer = ringBuffer;
        if (buffer != null
                && buffer.maxBytes() > 0L
                && (buffer.currentBytes() + inFlightCaptureBytes.get()) >= (buffer.maxBytes() / 2L)) {
            return ArgusPayloadWrappers.L1_PAYLOAD_BYTES;
        }
        return ArgusPayloadWrappers.MAX_PAYLOAD_BYTES;
    }

    public static boolean emitTransaction(
            String httpMethod,
            String routeTemplate,
            String path,
            int statusCode,
            long durationNanos
    ) {
        return emitTransaction(
                httpMethod,
                routeTemplate,
                path,
                statusCode,
                durationNanos,
                "",
                List.of(),
                Map.of(),
                Map.of(),
                new byte[0],
                new byte[0],
                false
        );
    }

    public static boolean emitTransaction(
            String httpMethod,
            String routeTemplate,
            String path,
            int statusCode,
            long durationNanos,
            String principalId,
            List<String> roles,
            Map<String, String> requestHeaders,
            Map<String, String> responseHeaders,
            byte[] requestPayload,
            byte[] responsePayload,
            boolean payloadTruncated
    ) {
        TelemetryRingBuffer<CapturedTransaction> buffer = ringBuffer;
        if (buffer == null) {
            return false;
        }
        return buffer.offer(new CapturedTransaction(
                httpMethod,
                routeTemplate,
                path,
                statusCode,
                durationNanos,
                principalId,
                roles,
                requestHeaders,
                responseHeaders,
                requestPayload,
                responsePayload,
                payloadTruncated,
                System.currentTimeMillis()
        ));
    }

    public static void reset() {
        ringBuffer = null;
        inFlightCaptureBytes.set(0L);
    }
}
