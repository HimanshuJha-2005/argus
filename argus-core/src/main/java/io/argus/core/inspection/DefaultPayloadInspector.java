package io.argus.core.inspection;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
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
    private static final int MAX_INSPECT_BYTES = 65_536;
    private static final int MAX_FINDINGS = 100;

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
                    Pattern.compile("-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
                    FindingCategory.SECRET_LEAK,
                    "Private Key PEM Block",
                    Severity.CRITICAL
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
        if (bytes == null || bytes.length == 0) {
            return new InspectionReport(false, List.of(), "{}", truncated);
        }

        if (bytes.length > MAX_INSPECT_BYTES) {
            byte[] bounded = new byte[MAX_INSPECT_BYTES];
            System.arraycopy(bytes, 0, bounded, 0, MAX_INSPECT_BYTES);
            bytes = bounded;
            truncated = true;
        }

        String payloadText = new String(bytes, StandardCharsets.UTF_8);
        List<SecurityFinding> findings = new ArrayList<>();

        // 1. Scan raw payload text
        scanText(payloadText, findings);

        // 2. Parse JSON once for decoded-string scanning and schema inference
        String schema = "{\"type\":\"string\"}";
        String trimmed = payloadText.stripLeading();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                JsonNode root = OBJECT_MAPPER.readTree(payloadText);
                if (payloadText.indexOf('\\') >= 0) {
                    scanJsonStrings(root, findings);
                }
                JsonNode openApiSchema = toOpenApiSchema(root);
                schema = OBJECT_MAPPER.writeValueAsString(openApiSchema);
            } catch (Exception ignored) {
                // Keep plain-string fallback schema
            }
        }

        if (findings.size() >= MAX_FINDINGS) {
            truncated = true;
        }
        boolean hasLeaks = !findings.isEmpty();
        return new InspectionReport(hasLeaks, findings, schema, truncated);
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

    private static void scanJsonStrings(JsonNode node, List<SecurityFinding> findings) {
        if (findings.size() >= MAX_FINDINGS || node == null) {
            return;
        }
        if (node.isTextual()) {
            scanText(node.asText(), findings);
        } else if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext() && findings.size() < MAX_FINDINGS) {
                Map.Entry<String, JsonNode> entry = fields.next();
                scanText(entry.getKey(), findings);
                scanJsonStrings(entry.getValue(), findings);
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                if (findings.size() >= MAX_FINDINGS) {
                    break;
                }
                scanJsonStrings(child, findings);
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
