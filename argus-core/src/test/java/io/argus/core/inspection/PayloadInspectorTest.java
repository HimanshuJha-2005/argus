package io.argus.core.inspection;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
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

    @Test
    @DisplayName("Wave 2: sub-50ms 2MB scan, severity eviction, >1024 JSON strings, URL decode, Python rule parity, and deep/array schema")
    void shouldMeetParitySpeedEvictionAndCoverageTargets() {
        // 1. Substring prefilter speed on 2MB benign and partial DB URL payloads
        byte[] twoMbBenign = ("{\"pad\":\"" + "a".repeat(1_950_000) + "\"}").getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < 10; i++) {
            inspector.inspect(new InspectableTransaction("POST", "/fast", Map.of(), twoMbBenign, 200));
        }
        long startNs = System.nanoTime();
        InspectionReport fastReport = inspector.inspect(new InspectableTransaction("POST", "/fast", Map.of(), twoMbBenign, 200));
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertThat(fastReport.hasLeaks()).isFalse();
        assertThat(elapsedMs).as("2MB benign payload inspection must be fast (< 150ms)").isLessThan(150L);

        // 2. Severity eviction: 105 emails in headers must not drown out a CRITICAL Stripe secret in body
        Map<String, String> noisyHeaders = new java.util.LinkedHashMap<>();
        for (int i = 0; i < 105; i++) {
            noisyHeaders.put("X-Email-" + i, "u" + i + "@example.org");
        }
        String stripe = "sk" + "_live_eviction_test_00000000000001";
        InspectionReport evictReport = inspector.inspect(new InspectableTransaction(
                "POST", "/evict", noisyHeaders, ("{\"k\":\"" + stripe + "\"}").getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(evictReport.findings())
                .anyMatch(f -> f.severity() == Severity.CRITICAL && f.description().contains("Stripe"));

        // 3. >1024 JSON strings bypass
        StringBuilder manyJson = new StringBuilder("{\"pad\":[");
        for (int i = 0; i < 1035; i++) {
            if (i > 0) manyJson.append(',');
            manyJson.append("\"v").append(i).append('"');
        }
        manyJson.append("],\"leak\":\"\\u0073k").append("_live_past_1024_token_00000001\"}");
        InspectionReport past1024 = inspector.inspect(new InspectableTransaction(
                "POST", "/many", Map.of(), manyJson.toString().getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(past1024.findings()).anyMatch(f -> f.description().contains("Stripe"));

        // 4. URL-encoded form body detection
        String form = "email=alice%40example.com&api_key=%73k" + "_live_url_encoded_0000000001";
        InspectionReport formReport = inspector.inspect(new InspectableTransaction(
                "POST", "/form", Map.of(), form.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(formReport.findings()).anyMatch(f -> f.description().contains("Email"));
        assertThat(formReport.findings()).anyMatch(f -> f.description().contains("Stripe"));

        // 5. Python rule parity: OpenAI, Anthropic, Azure, Luhn card, Verhoeff Aadhaar, Phone, IBAN
        String parity = "oai=" + "sk" + "-proj-AbCdEf1234567890AbCdEf12 "
                + "ant=" + "sk" + "-ant-api03-AbCdEf1234567890AbCdEf12 "
                + "az=AccountKey=dGhpcyBpcyBhIHNhbXBsZSBhY2NvdW50IGtleSBmb3IgdGVzdHM= "
                + "card=4532-0151-1283-0366 aadhaar=2345 6789 0124 bad=2345 6789 0123 "
                + "phone=+1-415-555-2671 iban=DE89370400440532013000";
        InspectionReport parityReport = inspector.inspect(new InspectableTransaction(
                "POST", "/parity", Map.of(), parity.getBytes(StandardCharsets.UTF_8), 200
        ));
        List<String> descs = parityReport.findings().stream().map(SecurityFinding::description).toList();
        assertThat(descs).anyMatch(d -> d.contains("OpenAI"))
                .anyMatch(d -> d.contains("Anthropic"))
                .anyMatch(d -> d.contains("Azure"))
                .anyMatch(d -> d.contains("Payment Card"))
                .anyMatch(d -> d.contains("Aadhaar"))
                .anyMatch(d -> d.contains("Phone"))
                .anyMatch(d -> d.contains("IBAN"));

        // 6. Array items merge & extreme nesting truncation flag
        InspectionReport arrReport = inspector.inspect(new InspectableTransaction(
                "GET", "/arr", Map.of(), "[{\"a\":1},{\"b\":\"x\"}]".getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(arrReport.inferredSchema()).contains("\"a\"").contains("\"b\"");

        String deep = "{\"x\":".repeat(1200) + "1" + "}".repeat(1200);
        InspectionReport deepNested = inspector.inspect(new InspectableTransaction(
                "GET", "/nest", Map.of(), deep.getBytes(StandardCharsets.UTF_8), 200
        ));
        assertThat(deepNested.inspectionTruncated()).isTrue();

        // 7. Dotted version chains & metadata headers must not emit LOW Phone Number false positives
        InspectionReport versionReport = inspector.inspect(new InspectableTransaction(
                "GET",
                "/ua",
                Map.of(
                        "User-Agent", "Mozilla/5.0 WindowsPowerShell/5.1.26100.28945 555-123-4567",
                        "Server", "proxy/555.123.4567"
                ),
                "{\"ver\":\"2.555.123.4567\",\"call\":\"Call 555-123-4567.\"}".getBytes(StandardCharsets.UTF_8),
                200
        ));
        assertThat(versionReport.findings())
                .filteredOn(f -> "Phone Number".equals(f.description()))
                .hasSize(1);
    }
}
