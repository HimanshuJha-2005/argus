package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DispatcherServletAdviceTest {

    private TelemetryRingBuffer<CapturedTransaction> ringBuffer;

    @BeforeEach
    void setUp() {
        ringBuffer = TelemetryRingBuffer.create(64);
        SensorBridge.registerRingBuffer(ringBuffer);
    }

    @AfterEach
    void tearDown() {
        SensorBridge.reset();
    }

    @Test
    @DisplayName("Should extract Spring Route Template from bestMatchingPattern attribute and emit CapturedTransaction")
    void shouldExtractRouteTemplateAndEmitTransaction() {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put(DispatcherServletAdvice.BEST_MATCHING_PATTERN_ATTR, "/api/v1/orders/{orderId}");

        HttpServletRequest fakeRequest = createFakeRequest("POST", "/api/v1/orders/ord_998124", attributes);
        HttpServletResponse fakeResponse = createFakeResponse(201);

        long startNanos = System.nanoTime() - 1_000_000L; // 1ms duration

        // When
        DispatcherServletAdvice.onExit(startNanos, fakeRequest, fakeResponse);

        // Then
        assertThat(ringBuffer.size())
                .as("Transaction must be offered to the ring buffer")
                .isEqualTo(1);

        List<CapturedTransaction> drained = new ArrayList<>();
        ringBuffer.drainTo(drained::add, 10);

        assertThat(drained).hasSize(1);
        CapturedTransaction tx = drained.getFirst();

        assertThat(tx.httpMethod()).isEqualTo("POST");
        assertThat(tx.routeTemplate()).isEqualTo("/api/v1/orders/{orderId}");
        assertThat(tx.path()).isEqualTo("/api/v1/orders/ord_998124");
        assertThat(tx.statusCode()).isEqualTo(201);
        assertThat(tx.durationNanos()).isGreaterThan(0L);
    }

    @Test
    @DisplayName("Should fallback to /_unmatched on 404 and preserve literal path on non-404 when bestMatchingPattern is absent")
    void shouldFallbackToLiteralPathWhenNoPatternFound() {
        HttpServletRequest okReq = createFakeRequest("GET", "/actuator/health", Map.of());
        HttpServletResponse okResp = createFakeResponse(200);
        DispatcherServletAdvice.onExit(System.nanoTime(), okReq, okResp, null);

        HttpServletRequest notFoundReq = createFakeRequest("GET", "/missing/404-scan", Map.of());
        HttpServletResponse notFoundResp = createFakeResponse(404);
        DispatcherServletAdvice.onExit(System.nanoTime(), notFoundReq, notFoundResp, null);

        List<CapturedTransaction> drained = new ArrayList<>();
        ringBuffer.drainTo(drained::add, 10);

        assertThat(drained).hasSize(2);
        assertThat(drained.get(0).routeTemplate()).isEqualTo("/actuator/health");
        assertThat(drained.get(1).routeTemplate()).isEqualTo("/_unmatched");
    }

    @Test
    @DisplayName("Should redact sensitive headers, extract principal, and capture bounded payloads")
    void shouldRedactSensitiveHeadersAndCaptureBoundedPayloads() {
        Map<String, Object> attributes = Map.of(
                DispatcherServletAdvice.BEST_MATCHING_PATTERN_ATTR, "/api/v1/users/{id}"
        );
        Map<String, String> reqHeaders = Map.of(
                "Authorization", "Bearer super-secret-jwt",
                "X-Api-Key", "raw-secret-key",
                "Content-Type", "application/json",
                "X-Principal-Id", "usr_alice",
                "X-Principal-Roles", "ADMIN,USER"
        );
        Map<String, String> respHeaders = Map.of(
                "Set-Cookie", "session=xyz",
                "Content-Type", "application/json"
        );

        HttpServletRequest req = createFakeRequest("POST", "/api/v1/users/usr_alice", attributes, reqHeaders);
        HttpServletResponse resp = createFakeResponse(201, respHeaders);
        byte[] bodyBytes = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);

        DispatcherServletAdvice.emitCaptured(
                System.nanoTime() - 500_000L,
                req,
                resp,
                "{\"name\":\"Alice\"}".getBytes(StandardCharsets.UTF_8),
                bodyBytes,
                false
        );

        List<CapturedTransaction> drained = new ArrayList<>();
        ringBuffer.drainTo(drained::add, 10);
        assertThat(drained).hasSize(1);

        CapturedTransaction tx = drained.getFirst();
        assertThat(tx.principalId()).isEmpty();
        assertThat(tx.roles()).isEmpty();
        assertThat(tx.requestHeaders().get("authorization")).isEqualTo("[REDACTED]");
        assertThat(tx.requestHeaders().get("x-api-key")).isEqualTo("[REDACTED]");
        assertThat(tx.requestHeaders().get("content-type")).isEqualTo("application/json");
        assertThat(tx.responseHeaders().get("set-cookie")).isEqualTo("[REDACTED]");
        assertThat(tx.responsePayload()).isEqualTo(bodyBytes);
        assertThat(tx.payloadTruncated()).isFalse();
    }

    @Test
    @DisplayName("Should redact expanded credential header names and bound header count and length")
    void shouldRedactExpandedSensitiveHeadersAndBoundSize() {
        Map<String, String> reqHeaders = new java.util.LinkedHashMap<>();
        reqHeaders.put("Api-Key", "k1");
        reqHeaders.put("X-Apikey", "k2");
        reqHeaders.put("X-Credential", "k3");
        reqHeaders.put("X-Private-Key", "k4");
        reqHeaders.put("X-Passwd", "k5");
        reqHeaders.put("X-Long-Header", "a".repeat(8000));
        for (int i = 0; i < 150; i++) {
            reqHeaders.put("X-Extra-" + i, "v");
        }
        Map<String, String> respHeaders = Map.of(
                "WWW-Authenticate", "Bearer realm=test",
                "Proxy-Authenticate", "Basic realm=proxy"
        );

        HttpServletRequest req = createFakeRequest("GET", "/hdr", Map.of(), reqHeaders);
        HttpServletResponse resp = createFakeResponse(401, respHeaders);
        DispatcherServletAdvice.emitCaptured(System.nanoTime(), req, resp, new byte[0], new byte[0], false);

        List<CapturedTransaction> drained = new ArrayList<>();
        ringBuffer.drainTo(drained::add, 10);
        CapturedTransaction tx = drained.getFirst();

        assertThat(tx.requestHeaders()).hasSizeLessThanOrEqualTo(128);
        if (tx.requestHeaders().containsKey("api-key")) {
            assertThat(tx.requestHeaders().get("api-key")).isEqualTo("[REDACTED]");
        }
        if (tx.requestHeaders().containsKey("x-apikey")) {
            assertThat(tx.requestHeaders().get("x-apikey")).isEqualTo("[REDACTED]");
        }
        if (tx.requestHeaders().containsKey("x-credential")) {
            assertThat(tx.requestHeaders().get("x-credential")).isEqualTo("[REDACTED]");
        }
        if (tx.requestHeaders().containsKey("x-private-key")) {
            assertThat(tx.requestHeaders().get("x-private-key")).isEqualTo("[REDACTED]");
        }
        if (tx.requestHeaders().containsKey("x-passwd")) {
            assertThat(tx.requestHeaders().get("x-passwd")).isEqualTo("[REDACTED]");
        }
        if (tx.requestHeaders().containsKey("x-long-header")) {
            assertThat(tx.requestHeaders().get("x-long-header")).hasSize(4096);
        }
        assertThat(tx.responseHeaders().get("www-authenticate")).isEqualTo("[REDACTED]");
        assertThat(tx.responseHeaders().get("proxy-authenticate")).isEqualTo("[REDACTED]");
    }

    @Test
    @DisplayName("Records HTTP 500 on unhandled exception, joins multi-value headers, and redacts underscore keys")
    void shouldRecord500OnUnhandledExceptionAndJoinMultiHeaders() {
        HttpServletRequest req = createFakeRequest(
                "GET",
                "/boom",
                Map.of(DispatcherServletAdvice.BEST_MATCHING_PATTERN_ATTR, "/boom"),
                Map.of("X-Api_Key", "raw-secret", "X-Tag", "a")
        );
        HttpServletResponse resp = (HttpServletResponse) Proxy.newProxyInstance(
                HttpServletResponse.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, methodObj, args) -> switch (methodObj.getName()) {
                    case "getStatus" -> 200;
                    case "getHeaderNames" -> List.of("X-Custom");
                    case "getHeaders" -> List.of("v1", "v2");
                    case "getHeader" -> "v1";
                    default -> null;
                }
        );

        DispatcherServletAdvice.onExit(System.nanoTime(), req, resp, new RuntimeException("unhandled"));

        List<CapturedTransaction> drained = new ArrayList<>();
        ringBuffer.drainTo(drained::add, 10);
        assertThat(drained).hasSize(1);
        CapturedTransaction tx = drained.getFirst();
        assertThat(tx.statusCode()).isEqualTo(500);
        assertThat(tx.requestHeaders().get("x-api_key")).isEqualTo("[REDACTED]");
        assertThat(tx.responseHeaders().get("x-custom")).isEqualTo("v1, v2");
    }

    // Helper dynamic proxies for lightweight servlet test fakes (no heavy servlet container needed)
    private static HttpServletRequest createFakeRequest(String method, String uri, Map<String, Object> attributes) {
        return createFakeRequest(method, uri, attributes, Map.of());
    }

    private static HttpServletRequest createFakeRequest(
            String method,
            String uri,
            Map<String, Object> attributes,
            Map<String, String> headers
    ) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, methodObj, args) -> switch (methodObj.getName()) {
                    case "getMethod" -> method;
                    case "getRequestURI" -> uri;
                    case "getAttribute" -> attributes.get(args[0]);
                    case "getHeaderNames" -> Collections.enumeration(headers.keySet());
                    case "getHeaders" -> {
                        String val = headers.get(args[0]);
                        yield val == null ? Collections.emptyEnumeration() : Collections.enumeration(List.of(val));
                    }
                    case "getHeader" -> headers.get(args[0]);
                    default -> null;
                }
        );
    }

    private static HttpServletResponse createFakeResponse(int status) {
        return createFakeResponse(status, Map.of());
    }

    private static HttpServletResponse createFakeResponse(int status, Map<String, String> headers) {
        return (HttpServletResponse) Proxy.newProxyInstance(
                HttpServletResponse.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, methodObj, args) -> switch (methodObj.getName()) {
                    case "getStatus" -> status;
                    case "getHeaderNames" -> headers.keySet();
                    case "getHeaders" -> {
                        String val = headers.get(args[0]);
                        yield val == null ? List.of() : List.of(val);
                    }
                    case "getHeader" -> headers.get(args[0]);
                    default -> null;
                }
        );
    }
}
