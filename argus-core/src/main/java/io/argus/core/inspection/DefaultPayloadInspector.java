package io.argus.core.inspection;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Production implementation of {@link PayloadInspector}.
 * Inspects payload bytes for secrets and PII at line rate, and infers JSON schema structures.
 */
final class DefaultPayloadInspector implements PayloadInspector {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final int MAX_INSPECT_BYTES = 2_097_152;
    private static final int MAX_FINDINGS = 100;
    private static final int MAX_JSON_STRINGS = 1024;
    private static final List<String> SENSITIVE_KEY_MARKERS = List.of(
            "sk_live_", "sk_test_", "pk_live_", "pk_test_", "rk_live_", "rk_test_",
            "AKIA", "ASIA",
            "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
            "AIza",
            "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
            "-----BEGIN ",
            "://"
    );

    // High-confidence secret and PII patterns
    private static final List<SecretRule> RULES = List.of(
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_])(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z_]{20,}(?![A-Za-z0-9_])"),
                    FindingCategory.SECRET_LEAK,
                    "Live/Test Stripe API Secret Key",
                    Severity.CRITICAL
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
                    FindingCategory.SECRET_LEAK,
                    "AWS Access Key ID",
                    Severity.CRITICAL
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"),
                    FindingCategory.SECRET_LEAK,
                    "GitHub Personal Access Token",
                    Severity.CRITICAL
            ),
            new SecretRule(
                    Pattern.compile("-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
                    FindingCategory.SECRET_LEAK,
                    "Private Key PEM Block",
                    Severity.CRITICAL
            ),
            new SecretRule(
                    Pattern.compile("(?:postgres|postgresql|mysql|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps)://[^:\\s\"'<>]{1,128}:(?:[^@\\s\"'<>:]|:(?!//)){1,256}@[^\\s\"'<>]{1,512}"),
                    FindingCategory.SECRET_LEAK,
                    "Database Connection String with Credentials",
                    Severity.CRITICAL
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "Google API Key",
                    Severity.HIGH
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\\d+-[A-Za-z0-9-]+-\\d+-[A-Za-z0-9]+)(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "Slack API Token",
                    Severity.HIGH
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_.+/=-]*"),
                    FindingCategory.SECRET_LEAK,
                    "JSON Web Token (JWT)",
                    Severity.HIGH
            ),
            new SecretRule(
                    Pattern.compile("(?<![0-9-])(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}(?![0-9-])"),
                    FindingCategory.PII_LEAK,
                    "US Social Security Number (SSN)",
                    Severity.HIGH
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])"),
                    FindingCategory.PII_LEAK,
                    "Indian Permanent Account Number (PAN)",
                    Severity.HIGH
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}\\.[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])"),
                    FindingCategory.PII_LEAK,
                    "Email Address",
                    Severity.MEDIUM
            )
    );

    @Override
    public InspectionReport inspect(InspectableTransaction transaction) {
        byte[] bytes = transaction.payloadBytes();
        boolean truncated = transaction.payloadTruncated();
        List<SecurityFinding> findings = new ArrayList<>();

        // 0. Scan transaction headers (even when body is empty)
        Map<String, String> headers = transaction.headers();
        if (headers != null && !headers.isEmpty()) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                if (findings.size() >= MAX_FINDINGS) {
                    truncated = true;
                    break;
                }
                if (entry.getKey() != null && !entry.getKey().isEmpty()) {
                    scanText(entry.getKey(), findings);
                }
                if (entry.getValue() != null && !entry.getValue().isEmpty()) {
                    scanText(entry.getValue(), findings);
                }
            }
        }

        if (bytes == null || bytes.length == 0) {
            if (findings.size() >= MAX_FINDINGS) {
                truncated = true;
            }
            return new InspectionReport(!findings.isEmpty(), findings, "{}", truncated);
        }

        if (bytes.length > MAX_INSPECT_BYTES) {
            byte[] bounded = new byte[MAX_INSPECT_BYTES];
            System.arraycopy(bytes, 0, bounded, 0, MAX_INSPECT_BYTES);
            bytes = bounded;
            truncated = true;
        }

        String payloadText = stripLeadingBom(new String(bytes, StandardCharsets.UTF_8));

        // 1. Scan raw payload text
        scanText(payloadText, findings);

        // 2. Stream-scan all decoded JSON strings (handles duplicate keys, top-level strings, BOM)
        //    and parse tree once for schema inference.
        String schema = "{\"type\":\"string\"}";
        String trimmed = payloadText.stripLeading();
        boolean looksLikeJson = trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.startsWith("\"");
        boolean hasBackslash = payloadText.indexOf('\\') >= 0;
        if (looksLikeJson) {
            if (hasBackslash) {
                if (scanJsonStringTokens(trimmed, findings)) {
                    truncated = true;
                }
            }
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                try {
                    JsonNode root = OBJECT_MAPPER.readTree(trimmed);
                    JsonNode openApiSchema = toOpenApiSchema(root);
                    schema = OBJECT_MAPPER.writeValueAsString(openApiSchema);
                } catch (Exception ignored) {
                    if (hasBackslash) {
                        truncated = true;
                    }
                }
            }
        }

        if (findings.size() >= MAX_FINDINGS) {
            truncated = true;
        }
        boolean hasLeaks = !findings.isEmpty();
        return new InspectionReport(hasLeaks, findings, schema, truncated);
    }

    private static String stripLeadingBom(String text) {
        if (text != null && !text.isEmpty() && text.charAt(0) == '\uFEFF') {
            return text.substring(1);
        }
        return text;
    }

    private static boolean scanJsonStringTokens(String jsonText, List<SecurityFinding> findings) {
        int seen = 0;
        try (JsonParser parser = OBJECT_MAPPER.getFactory().createParser(jsonText)) {
            JsonToken token;
            while ((token = parser.nextToken()) != null) {
                if (findings.size() >= MAX_FINDINGS) {
                    return true;
                }
                if (token == JsonToken.FIELD_NAME || token == JsonToken.VALUE_STRING) {
                    if (seen >= MAX_JSON_STRINGS) {
                        return true;
                    }
                    String text = parser.getText();
                    if (text != null && !text.isEmpty()) {
                        scanText(text, findings);
                        seen++;
                    }
                }
            }
            return false;
        } catch (Exception ignored) {
            return true;
        }
    }

    private static void scanText(String text, List<SecurityFinding> findings) {
        for (SecretRule rule : RULES) {
            if (findings.size() >= MAX_FINDINGS) {
                return;
            }
            Matcher matcher = rule.pattern().matcher(text);
            while (matcher.find()) {
                if (findings.size() >= MAX_FINDINGS) {
                    return;
                }
                String match = matcher.group();
                SecurityFinding finding = new SecurityFinding(
                        rule.category(),
                        rule.description(),
                        maskMatch(match),
                        rule.severity()
                );
                if (!findings.contains(finding)) {
                    findings.add(finding);
                }
            }
        }
    }

    private static String maskMatch(String secret) {
        if (secret == null || secret.length() <= 6) {
            return "***";
        }
        int len = secret.length();
        int maxVisible = Math.max(2, len / 3);
        int prefix = Math.min(6, Math.max(1, maxVisible / 2));
        int suffix = Math.min(4, Math.max(0, maxVisible - prefix));
        if (prefix + suffix == 0 || (len - prefix - suffix) < 4) {
            return "***";
        }
        return suffix > 0
                ? secret.substring(0, prefix) + "..." + secret.substring(len - suffix)
                : secret.substring(0, prefix) + "...";
    }

    private static boolean isSensitivePropertyName(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        for (String marker : SENSITIVE_KEY_MARKERS) {
            if (key.contains(marker)) {
                return true;
            }
        }
        for (SecretRule rule : RULES) {
            if (rule.pattern().matcher(key).find()) {
                return true;
            }
        }
        return false;
    }

    private static JsonNode toOpenApiSchema(JsonNode node) {
        if (node.isObject()) {
            var objNode = OBJECT_MAPPER.createObjectNode();
            objNode.put("type", "object");
            var properties = objNode.putObject("properties");
            node.fields().forEachRemaining(entry -> {
                String safeKey = isSensitivePropertyName(entry.getKey()) ? "<redacted_key>" : entry.getKey();
                properties.set(safeKey, toOpenApiSchema(entry.getValue()));
            });
            return objNode;
        } else if (node.isArray()) {
            var arrNode = OBJECT_MAPPER.createObjectNode();
            arrNode.put("type", "array");
            if (!node.isEmpty()) {
                arrNode.set("items", toOpenApiSchema(node.get(0)));
            } else {
                arrNode.putObject("items").put("type", "string");
            }
            return arrNode;
        } else if (node.isNumber()) {
            var numNode = OBJECT_MAPPER.createObjectNode();
            numNode.put("type", node.isIntegralNumber() ? "integer" : "number");
            return numNode;
        } else if (node.isBoolean()) {
            var boolNode = OBJECT_MAPPER.createObjectNode();
            boolNode.put("type", "boolean");
            return boolNode;
        } else if (node.isNull()) {
            var nullNode = OBJECT_MAPPER.createObjectNode();
            nullNode.put("type", "null");
            return nullNode;
        } else {
            var strNode = OBJECT_MAPPER.createObjectNode();
            strNode.put("type", "string");
            return strNode;
        }
    }

    private record SecretRule(
            Pattern pattern,
            FindingCategory category,
            String description,
            Severity severity
    ) {}
}
