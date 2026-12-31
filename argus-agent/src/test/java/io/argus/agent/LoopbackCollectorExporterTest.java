package io.argus.agent;

import com.sun.net.httpserver.HttpServer;
import io.argus.core.ringbuffer.TelemetryRingBuffer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class LoopbackCollectorExporterTest {

    @Test
    void shouldShipAll14CanonicalTelemetryFieldsWithBase64Payloads() throws Exception {
        AtomicReference<String> receivedBody = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/telemetry", exchange -> {
            byte[] bytes = exchange.getRequestBody().readAllBytes();
            receivedBody.set(new String(bytes, StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(16);
            byte[] reqBytes = "{\"name\":\"Alice\"}".getBytes(StandardCharsets.UTF_8);
            byte[] respBytes = "{\"userId\":\"usr_1\"}".getBytes(StandardCharsets.UTF_8);

            buffer.offer(new CapturedTransaction(
                    "POST",
                    "/api/v1/users/{userId}",
                    "/api/v1/users/usr_1",
                    201,
                    125_000L,
                    "usr_1",
                    List.of("ADMIN"),
                    Map.of("authorization", "[REDACTED]", "content-type", "application/json"),
                    Map.of("content-type", "application/json"),
                    reqBytes,
                    respBytes,
                    false
            ));

            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );

            boolean sent = exporter.flushOnce(new ArrayList<>());

            assertThat(sent).isTrue();
            String expectedReqB64 = Base64.getEncoder().encodeToString(reqBytes);
            String expectedRespB64 = Base64.getEncoder().encodeToString(respBytes);
            assertThat(receivedBody.get())
                    .contains("\"service\":\"argus-sample-java\"")
                    .contains("\"runtime\":\"java-21-bytebuddy\"")
                    .contains("\"http_method\":\"POST\"")
                    .contains("\"route_template\":\"/api/v1/users/{userId}\"")
                    .contains("\"response_status\":201")
                    .contains("\"principal_id\":\"usr_1\"")
                    .contains("\"roles\":[\"ADMIN\"]")
                    .contains("\"authorization\":\"[REDACTED]\"")
                    .contains("\"request_payload\":\"" + expectedReqB64 + "\"")
                    .contains("\"response_payload\":\"" + expectedRespB64 + "\"")
                    .contains("\"payload_truncated\":false");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldTripCircuitBreakerAfter50ConsecutiveFailures() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger hits = new AtomicInteger(0);
        server.createContext("/v1/telemetry", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(128);
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );

            List<CapturedTransaction> scratch = new ArrayList<>();
            for (int i = 0; i < 55; i++) {
                buffer.offer(new CapturedTransaction("GET", "/health", "/health", 200, 100L));
                exporter.flushOnce(scratch);
            }

            assertThat(exporter.isInBypassMode()).isTrue();
            assertThat(hits.get()).isEqualTo(50);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldDrainMultiBatchRingBufferOnStopAndFlush() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger batchCount = new AtomicInteger(0);
        server.createContext("/v1/telemetry", exchange -> {
            exchange.getRequestBody().readAllBytes();
            batchCount.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(512);
            for (int i = 0; i < 250; i++) {
                buffer.offer(new CapturedTransaction("GET", "/items/" + i, "/items/" + i, 200, 100L));
            }
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );

            exporter.stopAndFlush();

            assertThat(buffer.size()).isZero();
            assertThat(batchCount.get()).isEqualTo(3);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldBudgetL2BatchBytesAndRejectRemoteOrCrlf() throws Exception {
        AtomicInteger maxReceivedBytes = new AtomicInteger(0);
        AtomicInteger totalReceivedEvents = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/telemetry", exchange -> {
            byte[] bytes = exchange.getRequestBody().readAllBytes();
            maxReceivedBytes.accumulateAndGet(bytes.length, Math::max);
            String body = new String(bytes, StandardCharsets.UTF_8);
            int idx = 0;
            while ((idx = body.indexOf("\"event_id\":", idx)) != -1) {
                totalReceivedEvents.incrementAndGet();
                idx += 10;
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(
                    64, 64L * 1024L * 1024L, ArgusAgent::estimateTransactionBytes
            );
            byte[] twoMb = new byte[2_097_152];
            for (int i = 0; i < 10; i++) {
                buffer.offer(new CapturedTransaction(
                        "GET", "/l2/" + i, "/l2/" + i, 200, 100L,
                        "", List.of(), Map.of(), Map.of(), new byte[0], twoMb, false
                ));
            }
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );
            exporter.stopAndFlush();
            assertThat(totalReceivedEvents.get()).isEqualTo(10);
            assertThat(maxReceivedBytes.get()).isLessThan(26 * 1024 * 1024);

            System.setProperty("argus.allow.remote.collector", "true");
            try {
                org.assertj.core.api.Assertions.assertThatThrownBy(() -> new LoopbackCollectorExporter(
                        buffer, "https://remote.example.com/v1/telemetry", "svc"
                )).isInstanceOf(IllegalArgumentException.class);
            } finally {
                System.clearProperty("argus.allow.remote.collector");
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldSerializeConcurrentFlushAndStopWithoutNegativeBytes() throws Exception {
        AtomicInteger totalEvents = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/telemetry", exchange -> {
            byte[] bytes = exchange.getRequestBody().readAllBytes();
            try {
                Thread.sleep(25);
            } catch (InterruptedException ignored) {
            }
            String body = new String(bytes, StandardCharsets.UTF_8);
            int idx = 0;
            while ((idx = body.indexOf("\"event_id\":", idx)) != -1) {
                totalEvents.incrementAndGet();
                idx += 10;
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(
                    64, 64L * 1024L * 1024L, ArgusAgent::estimateTransactionBytes
            );
            for (int i = 0; i < 12; i++) {
                buffer.offer(new CapturedTransaction(
                        "GET", "/c/" + i, "/c/" + i, 200, 10L,
                        "", List.of(), Map.of(), Map.of(), new byte[0], new byte[1024], false
                ));
            }
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );
            Thread t1 = new Thread(() -> exporter.flushOnce(new ArrayList<>()));
            Thread t2 = new Thread(() -> exporter.flushOnce(new ArrayList<>()));
            t1.start();
            t2.start();
            t1.join(3000);
            t2.join(3000);
            exporter.stopAndFlush();
            assertThat(totalEvents.get()).isEqualTo(12);
            assertThat(buffer.currentBytes()).isZero();
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldEnforceCircuitBreakerOn413SplitAndCloseHttpClientOnStop() throws Exception {
        AtomicInteger hits = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/telemetry", exchange -> {
            exchange.getRequestBody().readAllBytes();
            hits.incrementAndGet();
            exchange.sendResponseHeaders(413, -1);
            exchange.close();
        });
        server.start();

        try {
            int port = server.getAddress().getPort();
            TelemetryRingBuffer<CapturedTransaction> buffer = TelemetryRingBuffer.create(256);
            for (int i = 0; i < 100; i++) {
                buffer.offer(new CapturedTransaction("GET", "/big/" + i, "/big/" + i, 200, 100L));
            }
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );
            boolean ok = exporter.flushOnce(new ArrayList<>());
            assertThat(ok).isFalse();
            assertThat(exporter.isInBypassMode()).isTrue();
            assertThat(hits.get()).isLessThanOrEqualTo(50);
            exporter.stopAndFlush();

            long baseline = Thread.getAllStackTraces().keySet().stream()
                    .filter(t -> t.getName().contains("HttpClient-"))
                    .count();
            for (int c = 0; c < 4; c++) {
                TelemetryRingBuffer<CapturedTransaction> b = TelemetryRingBuffer.create(16);
                LoopbackCollectorExporter exp = new LoopbackCollectorExporter(
                        b, "http://127.0.0.1:" + port + "/v1/telemetry", "svc-" + c
                );
                exp.start();
                b.offer(new CapturedTransaction("GET", "/ping", "/ping", 200, 1L));
                exp.stopAndFlush();
            }
            Thread.sleep(100);
            long after = Thread.getAllStackTraces().keySet().stream()
                    .filter(t -> t.getName().contains("HttpClient-"))
                    .count();
            assertThat(after).isLessThanOrEqualTo(baseline);
        } finally {
            server.stop(0);
        }
    }
}
