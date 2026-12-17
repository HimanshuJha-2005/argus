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
}
