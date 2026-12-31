package io.argus.core.inspection;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PayloadInspectorTest {

    private final PayloadInspector inspector = PayloadInspector.createDefault();

    @Test
    @DisplayName("Should detect high-severity secret leak when live API key appears in response payload")
    void shouldDetectLiveSecretKeyLeak() {
        // Given a Spring Boot endpoint response leaking a Stripe secret key
        String dummyLiveKey = "sk" + "_live_dummy_test_sample_token_998124";
        String jsonPayload = "{\n" +
                "    \"userId\": \"usr_99812\",\n" +
                "    \"status\": \"ACTIVE\",\n" +
                "    \"apiKey\": \"" + dummyLiveKey + "\"\n" +
                "}";

        InspectableTransaction transaction = new InspectableTransaction(
                "GET",
                "/api/v1/users/{id}",
                Map.of("Content-Type", "application/json"),
                jsonPayload.getBytes(StandardCharsets.UTF_8),
                200
        );

        // When
        InspectionReport report = inspector.inspect(transaction);

        // Then: Must flag leak and pinpoint the secret finding
        assertThat(report.hasLeaks())
                .as("Report should flag that a leak exists")
                .isTrue();

        assertThat(report.findings())
                .hasSize(1);

        SecurityFinding finding = report.findings().getFirst();
        assertThat(finding.category()).isEqualTo(FindingCategory.SECRET_LEAK);
        assertThat(finding.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(finding.matchedSample()).isEqualTo("sk_liv...8124");
    }

    @Test
    @DisplayName("Should pass cleanly without leaks for normal clean payload")
    void shouldPassCleanPayload() {
        String cleanJson = """
                {
                    "userId": "usr_99812",
                    "username": "johndoe",
                    "role": "MEMBER"
                }
                """;

        InspectableTransaction transaction = new InspectableTransaction(
                "GET",
                "/api/v1/users/{id}",
                Map.of("Content-Type", "application/json"),
                cleanJson.getBytes(StandardCharsets.UTF_8),
                200
        );

        InspectionReport report = inspector.inspect(transaction);

        assertThat(report.hasLeaks()).isFalse();
        assertThat(report.findings()).isEmpty();
        assertThat(report.inferredSchema())
                .contains("\"type\":\"object\"")
                .contains("\"properties\":")
                .contains("\"username\":{\"type\":\"string\"}")
                .contains("\"userId\":{\"type\":\"string\"}")
                .contains("\"role\":{\"type\":\"string\"}");
    }

    @Test
    @DisplayName("Should detect escaped secrets with UTF-8 BOM, duplicate keys, top-level strings, and headers")
    void shouldHandleBomDuplicateKeysTopLevelStringAndHeaders() {
        String escapedStripe = "\\u0073k_live_dummy_test_sample_token_998124";

        // Leading UTF-8 BOM
        String bomPayload = "\uFEFF{\"k\":\"" + escapedStripe + "\"}";
        InspectionReport bomReport = inspector.inspect(new InspectableTransaction(
                "POST", "/bom", Map.of(), bomPayload.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(bomReport.hasLeaks()).isTrue();
        assertThat(bomReport.inferredSchema()).contains("\"type\":\"object\"");

        // Duplicate JSON keys hiding escaped secret in earlier value
        String dupPayload = "{\"a\":\"" + escapedStripe + "\",\"a\":\"safe\"}";
        InspectionReport dupReport = inspector.inspect(new InspectableTransaction(
                "POST", "/dup", Map.of(), dupPayload.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(dupReport.hasLeaks()).isTrue();

        // Top-level JSON string literal
        String topStrPayload = "\"" + escapedStripe + "\"";
        InspectionReport strReport = inspector.inspect(new InspectableTransaction(
                "POST", "/str", Map.of(), topStrPayload.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(strReport.hasLeaks()).isTrue();

        // Invalid JSON with backslash marks inspectionTruncated=true
        String brokenJson = "{\"a\":\"" + escapedStripe + "\"";
        InspectionReport brokenReport = inspector.inspect(new InspectableTransaction(
                "POST", "/broken", Map.of(), brokenJson.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(brokenReport.inspectionTruncated()).isTrue();

        // Secret in headers with empty body
        String dummyStripe = "sk" + "_live_dummy_test_sample_token_998124";
        InspectionReport hdrReport = inspector.inspect(new InspectableTransaction(
                "GET", "/hdr", Map.of("X-Custom", dummyStripe), new byte[0], 200
        ));
        assertThat(hdrReport.hasLeaks()).isTrue();

        // Sensitive key redaction parity (GitHub, Google, Slack, credential URI)
        String ghKey = "gh" + "p_123456789012345678901234567890123456";
        String keyPayload = "{\"" + ghKey + "\":1,\"postgres://user:pass@host/db\":2,\"AIzaSyDummyGoogleKey012345678901234567\":3,\"xoxb-1234567890-abcdef\":4}";
        InspectionReport keyReport = inspector.inspect(new InspectableTransaction(
                "POST", "/keys", Map.of(), keyPayload.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(keyReport.inferredSchema())
                .doesNotContain(ghKey)
                .doesNotContain("postgres://")
                .doesNotContain("AIzaSyDummyGoogleKey")
                .doesNotContain("xoxb-1234567890")
                .contains("<redacted_key>");

        // Secrets beyond 64 KB (within 2 MB L2 cap) are detected
        String paddedPrefix = "a".repeat(500_000);
        String deepPayload = "{\"pad\":\"" + paddedPrefix + "\",\"tok\":\"" + dummyStripe + "\"}";
        InspectionReport deepReport = inspector.inspect(new InspectableTransaction(
                "GET", "/deep-l2", Map.of(), deepPayload.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(deepReport.hasLeaks()).isTrue();
        assertThat(deepReport.inspectionTruncated()).isFalse();

        // Publishable pk_live_/pk_test_ keys are client-public and must not trigger leaks; rk_live_ still must
        String pubKey = "pk" + "_live_51AbCdEfGhIjKlMnOpQrStUvWx";
        String rkKey = "rk" + "_live_51AbCdEfGhIjKlMnOpQrStUvWx";
        InspectionReport pubReport = inspector.inspect(new InspectableTransaction(
                "GET", "/stripe-pub", Map.of(), ("{\"publishable\":\"" + pubKey + "\"}").getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(pubReport.hasLeaks()).isFalse();

        InspectionReport rkReport = inspector.inspect(new InspectableTransaction(
                "GET", "/stripe-rk", Map.of(), ("{\"restricted\":\"" + rkKey + "\"}").getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(rkReport.hasLeaks()).isTrue();
    }
}
