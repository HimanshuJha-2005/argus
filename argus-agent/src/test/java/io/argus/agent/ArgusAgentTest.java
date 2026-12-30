package io.argus.agent;

import net.bytebuddy.agent.builder.AgentBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ArgusAgentTest {

    @Test
    @DisplayName("AgentBuilder must construct a valid transformer targeting DispatcherServlet")
    void shouldConstructValidAgentBuilder() {
        AgentBuilder builder = ArgusAgent.buildAgentBuilder();
        assertThat(builder).isNotNull();
    }

    @Test
    @DisplayName("Transaction byte estimator includes headers and metadata sizes")
    void shouldEstimateHeaderAndMetadataBytes() {
        CapturedTransaction tx = new CapturedTransaction(
                "POST",
                "/api/v1/items",
                "/api/v1/items",
                200,
                1000L,
                "alice",
                List.of("ROLE_USER"),
                Map.of("x-large", "v".repeat(2048)),
                Map.of("x-resp", "r".repeat(1024)),
                new byte[0],
                new byte[0],
                false
        );
        assertThat(ArgusAgent.estimateTransactionBytes(tx)).isGreaterThan(6000);
    }

    @Test
    @DisplayName("Adaptive capture limit allows 2 MB L2 under low load and falls back to 256 KB L1 under pressure")
    void shouldAdaptPayloadLimitUnderBufferPressure() {
        io.argus.core.ringbuffer.TelemetryRingBuffer<CapturedTransaction> rb =
                io.argus.core.ringbuffer.TelemetryRingBuffer.create(64, 2L * 1024L * 1024L, ArgusAgent::estimateTransactionBytes);
        SensorBridge.registerRingBuffer(rb);
        try {
            assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(ArgusPayloadWrappers.MAX_PAYLOAD_BYTES);
            rb.offer(new CapturedTransaction(
                    "GET", "/fill", "/fill", 200, 1L, "", List.of(), Map.of(), Map.of(),
                    new byte[0], new byte[1_100_000], false
            ));
            assertThat(SensorBridge.activePayloadLimitBytes()).isEqualTo(ArgusPayloadWrappers.L1_PAYLOAD_BYTES);
        } finally {
            SensorBridge.reset();
        }
    }

    @Test
    @DisplayName("Response wrapper skips binary/gzip bodies and preserves split UTF-16 surrogate pairs in getWriter")
    void shouldSkipBinaryOrGzipAndPreserveSplitSurrogatesInWriter() throws Exception {
        jakarta.servlet.ServletOutputStream noopOut = new jakarta.servlet.ServletOutputStream() {
            @Override public boolean isReady() { return true; }
            @Override public void setWriteListener(jakarta.servlet.WriteListener l) {}
            @Override public void write(int b) {}
        };
        java.io.StringWriter sinkWriter = new java.io.StringWriter();
        java.io.PrintWriter delegateWriter = new java.io.PrintWriter(sinkWriter);

        jakarta.servlet.http.HttpServletResponse binaryResp = (jakarta.servlet.http.HttpServletResponse) java.lang.reflect.Proxy.newProxyInstance(
                ArgusAgentTest.class.getClassLoader(),
                new Class<?>[]{jakarta.servlet.http.HttpServletResponse.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getContentType" -> "image/png";
                    case "getOutputStream" -> noopOut;
                    case "getHeader" -> null;
                    default -> null;
                }
        );
        ArgusPayloadWrappers.ArgusResponseWrapper binWrapper = new ArgusPayloadWrappers.ArgusResponseWrapper(binaryResp);
        binWrapper.getOutputStream().write(new byte[]{1, 2, 3, 4});
        assertThat(binWrapper.capturedBytes()).isEmpty();

        jakarta.servlet.http.HttpServletResponse textResp = (jakarta.servlet.http.HttpServletResponse) java.lang.reflect.Proxy.newProxyInstance(
                ArgusAgentTest.class.getClassLoader(),
                new Class<?>[]{jakarta.servlet.http.HttpServletResponse.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getContentType" -> "application/json; charset=UTF-8";
                    case "getCharacterEncoding" -> "UTF-8";
                    case "getWriter" -> delegateWriter;
                    case "getHeader" -> null;
                    default -> null;
                }
        );
        ArgusPayloadWrappers.ArgusResponseWrapper txtWrapper = new ArgusPayloadWrappers.ArgusResponseWrapper(textResp);
        String rocket = "🚀";
        txtWrapper.getWriter().write(new char[]{rocket.charAt(0)}, 0, 1);
        txtWrapper.getWriter().write(new char[]{rocket.charAt(1)}, 0, 1);
        txtWrapper.getWriter().flush();
        assertThat(new String(txtWrapper.capturedBytes(), java.nio.charset.StandardCharsets.UTF_8)).isEqualTo("🚀");
    }
}
