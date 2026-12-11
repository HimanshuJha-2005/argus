package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;

import java.util.List;
import java.util.Map;

/**
 * Fast in-process bridge between injected ByteBuddy advice bytecode and the core telemetry pipeline.
 * All methods are lock-free and thread-safe.
 */
public final class SensorBridge {

    private static volatile TelemetryRingBuffer<CapturedTransaction> ringBuffer;

    private SensorBridge() {}

    public static void registerRingBuffer(TelemetryRingBuffer<CapturedTransaction> buffer) {
        ringBuffer = buffer;
    }

    public static TelemetryRingBuffer<CapturedTransaction> getRingBuffer() {
        return ringBuffer;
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
                payloadTruncated
        ));
    }

    public static void reset() {
        ringBuffer = null;
    }
}
