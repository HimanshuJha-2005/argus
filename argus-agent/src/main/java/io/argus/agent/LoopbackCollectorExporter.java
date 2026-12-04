package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Non-blocking background exporter that drains the ring buffer and ships
 * TelemetryEvent batches to the local Argus Collector over loopback HTTP.
 */
public final class LoopbackCollectorExporter {

    public static final String DEFAULT_COLLECTOR_URL = "http://127.0.0.1:4319/v1/telemetry";
    private static final int MAX_BATCH_SIZE = 100;
    private static final long POLL_INTERVAL_MS = 50L;

    private final TelemetryRingBuffer<CapturedTransaction> ringBuffer;
    private final URI collectorUri;
    private final String serviceName;
    private final HttpClient httpClient;
    private volatile boolean running = false;
    private Thread workerThread;

    public LoopbackCollectorExporter(
            TelemetryRingBuffer<CapturedTransaction> ringBuffer,
            String collectorUrl,
            String serviceName
    ) {
        this.ringBuffer = ringBuffer;
        this.collectorUri = URI.create(collectorUrl);
        this.serviceName = serviceName;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(500))
                .build();
    }

    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        workerThread = new Thread(this::runLoop, "argus-loopback-exporter");
        workerThread.setDaemon(true);
        workerThread.start();
    }

    public synchronized void stop() {
        running = false;
        if (workerThread != null) {
            workerThread.interrupt();
        }
    }

    private void runLoop() {
        List<CapturedTransaction> batch = new ArrayList<>(MAX_BATCH_SIZE);
        while (running) {
            try {
                flushOnce(batch);
                Thread.sleep(POLL_INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception ignored) {
                // Never propagate exporter errors to the host JVM
            }
        }
    }

    public boolean flushOnce(List<CapturedTransaction> batch) {
        batch.clear();
        int drained = ringBuffer.drainTo(batch::add, MAX_BATCH_SIZE);
        if (drained == 0) {
            return true;
        }

        String jsonPayload = toBatchJson(batch, ringBuffer.droppedCount());
        try {
            HttpRequest request = HttpRequest.newBuilder(collectorUri)
                    .timeout(Duration.ofSeconds(1))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (Exception ignored) {
            return false;
        }
    }

    String toBatchJson(List<CapturedTransaction> events, long droppedTotal) {
        long nowMs = System.currentTimeMillis();
        StringBuilder sb = new StringBuilder(512);
        sb.append("{\"service\":\"").append(escapeJson(serviceName)).append('"')
          .append(",\"runtime\":\"java-21-bytebuddy\"")
          .append(",\"dropped_events_total\":").append(droppedTotal)
          .append(",\"events\":[");

        for (int i = 0; i < events.size(); i++) {
            if (i > 0) sb.append(',');
            CapturedTransaction tx = events.get(i);
            sb.append("{\"event_id\":\"").append(UUID.randomUUID()).append('"')
              .append(",\"timestamp_epoch_ms\":").append(nowMs)
              .append(",\"duration_nanos\":").append(tx.durationNanos())
              .append(",\"http_method\":\"").append(escapeJson(tx.httpMethod())).append('"')
              .append(",\"route_template\":\"").append(escapeJson(tx.routeTemplate())).append('"')
              .append(",\"path\":\"").append(escapeJson(tx.path())).append('"')
              .append(",\"response_status\":").append(tx.statusCode())
              .append('}');
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String escapeJson(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
