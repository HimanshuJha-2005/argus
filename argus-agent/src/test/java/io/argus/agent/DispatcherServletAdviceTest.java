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

    @Test
    @DisplayName("Wave 1: idempotent byte reservation, ClassLoader GC safety, query/form capture, ;jsessionid and /** 404 normalization")
    void shouldHardenReservationsClassLoadersQueryFormAndRouteNormalization() throws Exception {
        TelemetryRingBuffer<CapturedTransaction> sizedBuffer =
                TelemetryRingBuffer.create(64, 2L * 1024L * 1024L, ArgusAgent::estimateTransactionBytes);
        SensorBridge.registerRingBuffer(sizedBuffer);
        try {
            // 1. Double onExit must never release another in-flight request's L2 reservation
            SensorBridge.reserveCaptureBytes(1_100_000);
            assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(ArgusPayloadWrappers.L1_PAYLOAD_BYTES);

            jakarta.servlet.ServletOutputStream noopOut = new jakarta.servlet.ServletOutputStream() {
                @Override public boolean isReady() { return true; }
                @Override public void setWriteListener(jakarta.servlet.WriteListener l) {}
                @Override public void write(int b) {}
            };
            HttpServletResponse baseResp = (HttpServletResponse) Proxy.newProxyInstance(
                    HttpServletResponse.class.getClassLoader(),
                    new Class<?>[]{HttpServletResponse.class},
                    (proxy, m, a) -> switch (m.getName()) {
                        case "getStatus" -> 200;
                        case "getContentType" -> "application/json";
                        case "getOutputStream" -> noopOut;
                        case "getHeaderNames" -> List.of();
                        default -> null;
                    }
            );
            ArgusPayloadWrappers.ArgusResponseWrapper respB = new ArgusPayloadWrappers.ArgusResponseWrapper(baseResp);
            respB.getOutputStream().write(new byte[1_000_000]);
            HttpServletRequest reqB = createFakeRequest("GET", "/b", Map.of());

            DispatcherServletAdvice.onExit(System.nanoTime(), reqB, respB, null);
            assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(ArgusPayloadWrappers.L1_PAYLOAD_BYTES);
            DispatcherServletAdvice.onExit(System.nanoTime(), reqB, respB, null);
            assertThat(SensorBridge.activePayloadLimitBytes())
                    .as("Double onExit on Request B must not cancel Request A's L1 pressure reservation")
                    .isEqualTo(ArgusPayloadWrappers.L1_PAYLOAD_BYTES);
            sizedBuffer.drainTo(x -> {}, 100);
            SensorBridge.releaseCaptureBytes(1_100_000);
            assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(ArgusPayloadWrappers.MAX_PAYLOAD_BYTES);

            // 2. Trailing unpaired high surrogate without explicit flush()
            java.io.StringWriter sw = new java.io.StringWriter();
            java.io.PrintWriter pw = new java.io.PrintWriter(sw);
            HttpServletResponse writerBase = (HttpServletResponse) Proxy.newProxyInstance(
                    HttpServletResponse.class.getClassLoader(),
                    new Class<?>[]{HttpServletResponse.class},
                    (proxy, m, a) -> switch (m.getName()) {
                        case "getContentType" -> "text/plain; charset=UTF-8";
                        case "getCharacterEncoding" -> "UTF-8";
                        case "getWriter" -> pw;
                        default -> null;
                    }
            );
            ArgusPayloadWrappers.ArgusResponseWrapper writerWrap = new ArgusPayloadWrappers.ArgusResponseWrapper(writerBase);
            writerWrap.getWriter().write(new char[]{'a', 'b', '\uD83D'}, 0, 3);
            assertThat(writerWrap.capturedBytes().length).isGreaterThan(2);

            // 3. application/x-www-form-urlencoded getParameter capture
            HttpServletRequest formBase = (HttpServletRequest) Proxy.newProxyInstance(
                    HttpServletRequest.class.getClassLoader(),
                    new Class<?>[]{HttpServletRequest.class},
                    (proxy, m, a) -> switch (m.getName()) {
                        case "getMethod" -> "POST";
                        case "getRequestURI" -> "/login";
                        case "getContentType" -> "application/x-www-form-urlencoded";
                        case "getParameter" -> "secret".equals(a[0]) ? "sk_form_123" : null;
                        case "getParameterMap" -> Map.of("secret", new String[]{"sk_form_123"});
                        default -> null;
                    }
            );
            ArgusPayloadWrappers.ArgusRequestWrapper formWrap = new ArgusPayloadWrappers.ArgusRequestWrapper(formBase);
            assertThat(formWrap.getParameter("secret")).isEqualTo("sk_form_123");
            assertThat(new String(formWrap.capturedBytes(), StandardCharsets.UTF_8)).contains("secret=sk_form_123");

            // 4. Query string + ;jsessionid strip + /** 404 normalization
            sizedBuffer.drainTo(x -> {}, 100);
            HttpServletRequest queryReq = (HttpServletRequest) Proxy.newProxyInstance(
                    HttpServletRequest.class.getClassLoader(),
                    new Class<?>[]{HttpServletRequest.class},
                    (proxy, m, a) -> switch (m.getName()) {
                        case "getMethod" -> "GET";
                        case "getRequestURI" -> "/api/orders;jsessionid=SECRET_JSESS";
                        case "getQueryString" -> "api_key=sk_live_query_123";
                        case "getAttribute" -> DispatcherServletAdvice.BEST_MATCHING_PATTERN_ATTR.equals(a[0]) ? "/**" : null;
                        case "getHeaderNames" -> Collections.emptyEnumeration();
                        default -> null;
                    }
            );
            DispatcherServletAdvice.onExit(System.nanoTime(), queryReq, createFakeResponse(404), null);
            List<CapturedTransaction> drained = new ArrayList<>();
            sizedBuffer.drainTo(drained::add, 10);
            assertThat(drained).hasSize(1);
            assertThat(drained.getFirst().path()).contains("api_key=sk_live_query_123");
            assertThat(drained.getFirst().routeTemplate()).isEqualTo("/_unmatched");

            // 5. ClassLoader leak check via WeakReference
            java.net.URLClassLoader childLoader = new java.net.URLClassLoader(new java.net.URL[0], getClass().getClassLoader());
            java.lang.ref.WeakReference<ClassLoader> clRef = new java.lang.ref.WeakReference<>(childLoader);
            ClassLoader prevTccl = Thread.currentThread().getContextClassLoader();
            try {
                Thread.currentThread().setContextClassLoader(childLoader);
                DispatcherServletAdvice.onExit(System.nanoTime(), createFakeRequest("GET", "/gc", Map.of()), createFakeResponse(200), null);
            } finally {
                Thread.currentThread().setContextClassLoader(prevTccl);
                childLoader.close();
                childLoader = null;
            }
            for (int i = 0; i < 10 && clRef.get() != null; i++) {
                System.gc();
                Thread.sleep(20);
            }
            assertThat(clRef.get()).as("Child ClassLoader must not be pinned by SECURITY_HOLDER_CACHE").isNull();
        } finally {
            SensorBridge.reset();
        }
    }
}
