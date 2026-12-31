package io.argus.sample;

import io.argus.agent.ArgusAgent;
import io.argus.agent.CapturedTransaction;
import io.argus.agent.SensorBridge;
import io.argus.core.inspection.FindingCategory;
import io.argus.core.inspection.InspectableTransaction;
import io.argus.core.inspection.InspectionReport;
import io.argus.core.inspection.PayloadInspector;
import io.argus.core.inspection.Severity;
import net.bytebuddy.agent.ByteBuddyAgent;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ArgusAgentIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate restTemplate;

    private static final PayloadInspector PAYLOAD_INSPECTOR = PayloadInspector.createDefault();

    @BeforeAll
    static void attachArgusSensor() {
        // Dynamically attach the Argus bytecode agent before Spring servlet handling executes
        Instrumentation inst = ByteBuddyAgent.install();
        ArgusAgent.premain(null, inst);
    }

    @Test
    @DisplayName("GET /api/v1/orders/{orderId}: Sensor must capture transaction and resolve Route Template")
    void shouldCaptureCleanOrderRouteTemplate() {
        String url = "http://localhost:" + port + "/api/v1/orders/ord_987654";
        ResponseEntity<String> response = restTemplate.getForEntity(url, String.class);

        assertThat(response.getStatusCode().value()).isEqualTo(200);

        List<CapturedTransaction> transactions = drainCapturedTransactions();
        assertThat(transactions)
                .as("SensorBridge must have captured the transaction")
                .isNotEmpty();

        CapturedTransaction tx = transactions.stream()
                .filter(t -> t.path().equals("/api/v1/orders/ord_987654"))
                .findFirst()
                .orElseThrow();

        assertThat(tx.httpMethod()).isEqualTo("GET");
        assertThat(tx.routeTemplate()).isEqualTo("/api/v1/orders/{orderId}");
        assertThat(tx.statusCode()).isEqualTo(200);
        assertThat(tx.durationNanos()).isGreaterThan(0L);

        // Verify payload has no leaks
        InspectionReport report = PAYLOAD_INSPECTOR.inspect(new InspectableTransaction(
                tx.httpMethod(),
                tx.routeTemplate(),
                Map.of(),
                response.getBody().getBytes(StandardCharsets.UTF_8),
                tx.statusCode()
        ));
        assertThat(report.hasLeaks()).isFalse();
    }

    @Test
    @DisplayName("GET /api/v1/internal/dump: Sensor must capture route and PayloadInspector must flag live Stripe secret leak")
    void shouldCaptureAndDetectLiveSecretLeakInDump() {
        String url = "http://localhost:" + port + "/api/v1/internal/dump";
        ResponseEntity<String> response = restTemplate.getForEntity(url, String.class);

        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody()).contains("sk" + "_live_dummy");

        List<CapturedTransaction> transactions = drainCapturedTransactions();
        CapturedTransaction tx = transactions.stream()
                .filter(t -> t.path().equals("/api/v1/internal/dump"))
                .findFirst()
                .orElseThrow();

        assertThat(tx.routeTemplate()).isEqualTo("/api/v1/internal/dump");
        assertThat(tx.responsePayload()).isNotEmpty();

        // Warm up JIT for line-rate benchmark using bytes captured directly inside the ByteBuddy sensor
        InspectableTransaction txToInspect = new InspectableTransaction(
                tx.httpMethod(),
                tx.routeTemplate(),
                tx.responseHeaders(),
                tx.responsePayload(),
                tx.statusCode()
        );
        for (int i = 0; i < 500; i++) {
            PAYLOAD_INSPECTOR.inspect(txToInspect);
        }

        // Measure steady-state inspection latency across a batch to avoid single-sample scheduling jitter
        final int iterations = 100;
        InspectionReport report = null;
        long start = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            report = PAYLOAD_INSPECTOR.inspect(txToInspect);
        }
        long avgLatencyNanos = (System.nanoTime() - start) / iterations;

        assertThat(report).isNotNull();
        assertThat(report.hasLeaks()).isTrue();
        assertThat(report.findings()).hasSize(1);
        assertThat(report.findings().getFirst().category()).isEqualTo(FindingCategory.SECRET_LEAK);
        assertThat(report.findings().getFirst().severity()).isEqualTo(Severity.CRITICAL);
        assertThat(report.findings().getFirst().matchedSample()).isEqualTo("sk_liv...8124");

        // Verify sub-millisecond execution (< 1ms = 1,000,000 nanos) on warm JIT path
        assertThat(avgLatencyNanos)
                .as("Secret leak detection must execute in under 1 millisecond on warm path")
                .isLessThan(1_000_000L);
    }

    @Test
    @DisplayName("POST /api/v1/users/{userId}: Sensor captures POST route template and infers schema")
    void shouldCapturePostRouteAndInferSchema() {
        String url = "http://localhost:" + port + "/api/v1/users/usr_alpha_99";
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);

        String requestBody = """
                {
                    "name": "Alice Developer",
                    "email": "alice@startup.io",
                    "role": "SYSTEMS_LEAD"
                }
                """;

        HttpEntity<String> entity = new HttpEntity<>(requestBody, headers);
        ResponseEntity<String> response = restTemplate.postForEntity(url, entity, String.class);

        assertThat(response.getStatusCode().value()).isEqualTo(201);

        List<CapturedTransaction> transactions = drainCapturedTransactions();
        CapturedTransaction tx = transactions.stream()
                .filter(t -> t.path().equals("/api/v1/users/usr_alpha_99"))
                .findFirst()
                .orElseThrow();

        assertThat(tx.httpMethod()).isEqualTo("POST");
        assertThat(tx.routeTemplate()).isEqualTo("/api/v1/users/{userId}");
        assertThat(tx.statusCode()).isEqualTo(201);
        assertThat(tx.requestPayload()).isNotEmpty();

        // Verify request payload schema inference directly from ByteBuddy-captured request bytes
        InspectionReport requestReport = PAYLOAD_INSPECTOR.inspect(new InspectableTransaction(
                tx.httpMethod(),
                tx.routeTemplate(),
                tx.requestHeaders(),
                tx.requestPayload(),
                tx.statusCode()
        ));

        assertThat(requestReport.hasLeaks()).isTrue();
        assertThat(requestReport.findings())
                .anyMatch(f -> f.category() == io.argus.core.inspection.FindingCategory.PII_LEAK);
        assertThat(requestReport.inferredSchema())
                .contains("\"type\":\"object\"")
                .contains("\"properties\":")
                .contains("\"name\":{\"type\":\"string\"}")
                .contains("\"email\":{\"type\":\"string\"}");
    }

    @Test
    @DisplayName("Filter 403 rejections and StreamingResponseBody async endpoints must be captured cleanly without leaking capture bytes")
    void shouldCaptureFilterRejectionsAndStreamingResponses() throws Exception {
        drainCapturedTransactions();

        ResponseEntity<String> blockedResp = restTemplate.getForEntity(
                "http://localhost:" + port + "/api/v1/filter-blocked", String.class
        );
        assertThat(blockedResp.getStatusCode().value()).isEqualTo(403);

        ResponseEntity<String> streamResp = restTemplate.getForEntity(
                "http://localhost:" + port + "/api/v1/stream", String.class
        );
        assertThat(streamResp.getStatusCode().value()).isEqualTo(200);
        assertThat(streamResp.getBody()).contains("streamed_chunk");

        // Give async completion a brief moment if needed
        Thread.sleep(50);
        List<CapturedTransaction> transactions = drainCapturedTransactions();
        CapturedTransaction filterTx = transactions.stream()
                .filter(t -> t.path().equals("/api/v1/filter-blocked"))
                .findFirst()
                .orElse(null);
        assertThat(filterTx).as("Filter-blocked 403 response must be captured").isNotNull();
        assertThat(filterTx.statusCode()).isEqualTo(403);
        assertThat(new String(filterTx.responsePayload(), StandardCharsets.UTF_8)).contains("filter_secret");

        CapturedTransaction streamTx = transactions.stream()
                .filter(t -> t.path().equals("/api/v1/stream"))
                .findFirst()
                .orElse(null);
        assertThat(streamTx).as("StreamingResponseBody endpoint must be captured").isNotNull();
        assertThat(new String(streamTx.responsePayload(), StandardCharsets.UTF_8)).contains("streamed_chunk");
        assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(io.argus.agent.ArgusPayloadWrappers.MAX_PAYLOAD_BYTES);
    }

    @org.springframework.boot.test.context.TestConfiguration
    static class StressEndpointsConfig {
        @org.springframework.context.annotation.Bean
        jakarta.servlet.Filter testBlockingFilter() {
            return new org.springframework.web.filter.OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(
                        jakarta.servlet.http.HttpServletRequest request,
                        jakarta.servlet.http.HttpServletResponse response,
                        jakarta.servlet.FilterChain filterChain
                ) throws jakarta.servlet.ServletException, java.io.IOException {
                    if ("/api/v1/filter-blocked".equals(request.getRequestURI())) {
                        response.setStatus(403);
                        response.setContentType("application/json");
                        response.getWriter().write("{\"error\":\"forbidden\",\"key\":\"sk" + "_live_filter_secret_0001\"}");
                        response.getWriter().flush();
                        return;
                    }
                    filterChain.doFilter(request, response);
                }
            };
        }

        @org.springframework.web.bind.annotation.RestController
        static class StreamController {
            @org.springframework.web.bind.annotation.GetMapping("/api/v1/stream")
            public ResponseEntity<org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody> stream() {
                org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody body = out -> {
                    try {
                        Thread.sleep(20);
                    } catch (InterruptedException ignored) {
                    }
                    out.write("{\"status\":\"streamed_chunk\",\"pad\":\"ok\"}".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                };
                return ResponseEntity.ok()
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .body(body);
            }
        }
    }

    private static List<CapturedTransaction> drainCapturedTransactions() {
        List<CapturedTransaction> list = new ArrayList<>();
        if (SensorBridge.getRingBuffer() != null) {
            SensorBridge.getRingBuffer().drainTo(list::add, 100);
        }
        return list;
    }
}
