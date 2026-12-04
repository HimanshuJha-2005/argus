package io.argus.agent;

import com.sun.net.httpserver.HttpServer;
import io.argus.core.ringbuffer.TelemetryRingBuffer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class LoopbackCollectorExporterTest {

    @Test
    void shouldShipCapturedTransactionsAsTelemetryBatchToCollector() throws Exception {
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
            buffer.offer(new CapturedTransaction("GET", "/api/v1/orders/{orderId}", "/api/v1/orders/ord_1", 200, 125_000L));

            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(
                    buffer,
                    "http://127.0.0.1:" + port + "/v1/telemetry",
                    "argus-sample-java"
            );

            boolean sent = exporter.flushOnce(new ArrayList<>());

            assertThat(sent).isTrue();
            assertThat(receivedBody.get())
                    .contains("\"service\":\"argus-sample-java\"")
                    .contains("\"runtime\":\"java-21-bytebuddy\"")
                    .contains("\"http_method\":\"GET\"")
                    .contains("\"route_template\":\"/api/v1/orders/{orderId}\"")
                    .contains("\"response_status\":200");
        } finally {
            server.stop(0);
        }
    }
}
