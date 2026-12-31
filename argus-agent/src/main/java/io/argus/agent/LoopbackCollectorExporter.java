package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Non-blocking background exporter that drains the ring buffer and ships
 * canonical 14-field TelemetryEvent batches to the local Argus Collector over loopback HTTP.
 * Includes a half-open circuit breaker (50 failures -> 60s bypass cooldown).
 */
public final class LoopbackCollectorExporter {

    public static final String DEFAULT_COLLECTOR_URL = "http://127.0.0.1:4319/v1/telemetry";
    private static final int MAX_BATCH_SIZE = 100;
    private static final long MAX_BATCH_BYTES = 16L * 1024L * 1024L;
    private static final long POLL_INTERVAL_MS = 50L;
    private static final long SHUTDOWN_DEADLINE_NANOS = 2_000_000_000L;
    private static final int FAILURE_THRESHOLD = 50;
    private static final long COOLDOWN_NANOS = 60_000_000_000L;

    private final TelemetryRingBuffer<CapturedTransaction> ringBuffer;
    private final URI collectorUri;
    private final String serviceName;
    private final String producerId;
    private final String collectorToken;
    private final HttpClient httpClient;
    private final AtomicBoolean clientClosed = new AtomicBoolean(false);
    private final ReentrantLock flushLock = new ReentrantLock();
    private volatile boolean running = false;
    private Thread workerThread;

    private volatile int consecutiveFailures = 0;
    private volatile long circuitOpenedAtNanos = 0L;
    private volatile boolean bypassOpen = false;
    private volatile long exportFailedEventsTotal = 0L;

    public LoopbackCollectorExporter(
            TelemetryRingBuffer<CapturedTransaction> ringBuffer,
            String collectorUrl,
            String serviceName
    ) {
        this.ringBuffer = ringBuffer;
        URI parsed = URI.create(collectorUrl);
        if (!isLoopbackUri(parsed)) {
            throw new IllegalArgumentException("Collector URL must target local loopback: " + collectorUrl);
        }
        this.collectorUri = parsed;
        this.serviceName = serviceName;
        this.producerId = "java-" + ProcessHandle.current().pid();
        String rawToken = System.getProperty("argus.collector.token");
        if (rawToken == null || rawToken.isBlank()) {
            rawToken = System.getenv("ARGUS_COLLECTOR_TOKEN");
        }
        String trimmedToken = rawToken == null ? "" : rawToken.trim();
        if (trimmedToken.indexOf('\r') >= 0 || trimmedToken.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Collector token must not contain CR or LF characters");
        }
        this.collectorToken = trimmedToken;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(500))
                .build();
    }

    private static boolean isLoopbackUri(URI uri) {
        if (uri == null || uri.getScheme() == null) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) {
            return false;
        }
        String lowerHost = host.toLowerCase(java.util.Locale.ROOT);
        return lowerHost.equals("127.0.0.1") || lowerHost.equals("localhost") || lowerHost.equals("::1") || lowerHost.equals("[::1]");
    }

    public boolean isInBypassMode() {
        return bypassOpen && (System.nanoTime() - circuitOpenedAtNanos) < COOLDOWN_NANOS;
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
        closeHttpClient();
    }

    /**
     * Stops the background worker and synchronously drains remaining buffered telemetry
     * so short-lived CI test JVMs do not lose trailing events on exit.
     */
    public void stopAndFlush() {
        Thread worker;
        synchronized (this) {
            running = false;
            worker = workerThread;
            if (worker != null) {
                worker.interrupt();
            }
        }
        try {
            long deadline = System.nanoTime() + SHUTDOWN_DEADLINE_NANOS;
            if (worker != null && worker != Thread.currentThread()) {
                try {
                    worker.join(2000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            List<CapturedTransaction> batch = new ArrayList<>(MAX_BATCH_SIZE);
            for (int pass = 0; pass < 200 && ringBuffer.size() > 0 && !isInBypassMode(); pass++) {
                if (System.nanoTime() >= deadline) {
                    break;
                }
                if (!flushOnce(batch)) {
                    break;
                }
            }
        } finally {
            closeHttpClient();
        }
    }

    private void closeHttpClient() {
        if (!clientClosed.compareAndSet(false, true)) {
            return;
        }
        try {
            httpClient.shutdownNow();
            httpClient.close();
        } catch (Throwable ignored) {
            // Shutdown cleanup must never break host shutdown
        }
    }

    private void runLoop() {
        List<CapturedTransaction> batch = new ArrayList<>(MAX_BATCH_SIZE);
        while (running) {
            try {
                boolean ok = flushOnce(batch);
                if (ok && !batch.isEmpty() && ringBuffer.size() > 0 && !isInBypassMode()) {
                    continue;
                }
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
        flushLock.lock();
        try {
            if (clientClosed.get() || isInBypassMode()) {
                return false;
            }

            batch.clear();
            int drained = ringBuffer.drainTo(batch::add, MAX_BATCH_SIZE, MAX_BATCH_BYTES);
            if (drained == 0) {
                return true;
            }
            return sendBatchWithSplitRetry(batch);
        } finally {
            flushLock.unlock();
        }
    }

    private boolean sendBatchWithSplitRetry(List<CapturedTransaction> batch) {
        if (isInBypassMode() || clientClosed.get()) {
            return false;
        }
        String jsonPayload = toBatchJson(batch, ringBuffer.droppedCount());
        Duration reqTimeout = jsonPayload.length() > (1024 * 1024)
                ? Duration.ofSeconds(5)
                : Duration.ofSeconds(1);
        try {
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(collectorUri)
                    .timeout(reqTimeout)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8));
            if (!collectorToken.isEmpty()) {
                reqBuilder.header("Authorization", "Bearer " + collectorToken);
            }
            HttpResponse<Void> response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.discarding());
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                consecutiveFailures = 0;
                bypassOpen = false;
                return true;
            }
            if (status == 413 && batch.size() > 1) {
                consecutiveFailures++;
                if (consecutiveFailures >= FAILURE_THRESHOLD) {
                    bypassOpen = true;
                    circuitOpenedAtNanos = System.nanoTime();
                    exportFailedEventsTotal += batch.size();
                    return false;
                }
                int mid = batch.size() / 2;
                boolean left = sendBatchWithSplitRetry(new ArrayList<>(batch.subList(0, mid)));
                boolean right = sendBatchWithSplitRetry(new ArrayList<>(batch.subList(mid, batch.size())));
                return left && right;
            }
            recordFailure(batch.size());
            return false;
        } catch (Exception ignored) {
            recordFailure(batch.size());
            return false;
        }
    }

    private void recordFailure(int eventCount) {
        exportFailedEventsTotal += eventCount;
        consecutiveFailures++;
        if (consecutiveFailures >= FAILURE_THRESHOLD) {
            bypassOpen = true;
            circuitOpenedAtNanos = System.nanoTime();
        }
    }

    String toBatchJson(List<CapturedTransaction> events, long droppedTotal) {
        long nowMs = System.currentTimeMillis();
        Base64.Encoder b64 = Base64.getEncoder();
        StringBuilder sb = new StringBuilder(1024);
        sb.append("{\"service\":\"").append(escapeJson(serviceName)).append('"')
          .append(",\"runtime\":\"java-21-bytebuddy\"")
          .append(",\"producer_id\":\"").append(escapeJson(producerId)).append('"')
          .append(",\"dropped_events_total\":").append(droppedTotal)
          .append(",\"export_failed_events_total\":").append(exportFailedEventsTotal)
          .append(",\"events\":[");

        for (int i = 0; i < events.size(); i++) {
            if (i > 0) sb.append(',');
            CapturedTransaction tx = events.get(i);
            long tsMs = tx.timestampEpochMs() > 0L ? tx.timestampEpochMs() : nowMs;
            sb.append("{\"event_id\":\"").append(UUID.randomUUID()).append('"')
              .append(",\"timestamp_epoch_ms\":").append(tsMs)
              .append(",\"duration_nanos\":").append(tx.durationNanos())
              .append(",\"http_method\":\"").append(escapeJson(tx.httpMethod())).append('"')
              .append(",\"route_template\":\"").append(escapeJson(tx.routeTemplate())).append('"')
              .append(",\"path\":\"").append(escapeJson(tx.path())).append('"')
              .append(",\"response_status\":").append(tx.statusCode())
              .append(",\"principal_id\":\"").append(escapeJson(tx.principalId())).append('"')
              .append(",\"roles\":");
            appendStringArray(sb, tx.roles());
            sb.append(",\"request_headers\":");
            appendStringMap(sb, tx.requestHeaders());
            sb.append(",\"response_headers\":");
            appendStringMap(sb, tx.responseHeaders());
            sb.append(",\"request_payload\":\"")
              .append(tx.requestPayload().length == 0 ? "" : b64.encodeToString(tx.requestPayload()))
              .append("\",\"response_payload\":\"")
              .append(tx.responsePayload().length == 0 ? "" : b64.encodeToString(tx.responsePayload()))
              .append("\",\"payload_truncated\":").append(tx.payloadTruncated())
              .append('}');
        }
        sb.append("]}");
        return sb.toString();
    }

    private static void appendStringArray(StringBuilder sb, List<String> items) {
        sb.append('[');
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(escapeJson(items.get(i))).append('"');
        }
        sb.append(']');
    }

    private static void appendStringMap(StringBuilder sb, Map<String, String> map) {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, String> entry : map.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(escapeJson(entry.getKey())).append("\":\"")
              .append(escapeJson(entry.getValue())).append('"');
        }
        sb.append('}');
    }

    private static String escapeJson(String value) {
        if (value == null) return "";
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
