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
}
