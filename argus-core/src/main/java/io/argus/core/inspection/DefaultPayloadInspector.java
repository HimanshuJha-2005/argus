package io.argus.core.inspection;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.math.BigInteger;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Production implementation of {@link PayloadInspector}.
 * Uses substring/digit prefilters, severity-aware finding eviction, bounded URL/Unicode unescaping,
 * and iterative JSON schema inference with array item unioning.
 */
final class DefaultPayloadInspector implements PayloadInspector {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final int MAX_INSPECT_BYTES = 2_097_152;
    private static final int MAX_FINDINGS = 100;
    private static final int MAX_SCHEMA_DEPTH = 64;
    private static final int MAX_ARRAY_SCHEMA_SAMPLE = 16;
    private static final Set<String> METADATA_HEADERS_NO_LOW_PHONE = Set.of(
            "accept", "accept-encoding", "accept-language", "cache-control", "connection",
            "content-length", "content-type", "date", "etag", "expires", "host",
            "if-modified-since", "if-none-match", "last-modified", "pragma", "server",
            "user-agent", "vary", "via", "x-powered-by"
    );

    private static final Pattern HEX_32_LOWER = Pattern.compile("^[0-9a-f]{32}$");
    private static final Pattern HEX_ONLY = Pattern.compile("^[0-9a-fA-F]{32,}$");
    private static final Pattern UUID_RE = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern ENTROPY_TOKEN = Pattern.compile("[A-Za-z0-9+/_-]+={0,2}");
    private static final Pattern PERCENT_HEX = Pattern.compile("%[0-9a-fA-F]{2}");
    private static final Pattern RAW_UNICODE_ESC = Pattern.compile("\\\\u([0-9a-fA-F]{4})");

    private static final List<String> SENSITIVE_KEY_MARKERS = List.of(
            "sk_live_", "sk_test_", "rk_live_", "rk_test_",
            "sk-ant-", "sk-proj-", "sk-svcacct-",
            "AKIA", "ASIA",
            "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
            "hf_", "npm_", "pypi-", "SG.",
            "AIza", "AccountKey=",
            "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
            "-----BEGIN ", "://", "jdbc:"
    );

    private static final List<SecretRule> RULES = List.of(
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_]{20,}(?![A-Za-z0-9_])"),
                    FindingCategory.SECRET_LEAK,
                    "Live/Test Stripe API Secret Key",
                    Severity.CRITICAL,
                    new String[]{"_live_", "_test_"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])sk-ant-(?:api\\d+-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "Anthropic API Key",
                    Severity.CRITICAL,
                    new String[]{"sk-ant-"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "OpenAI API Key",
                    Severity.CRITICAL,
                    new String[]{"sk-proj-", "sk-svcacct-"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
                    FindingCategory.SECRET_LEAK,
                    "AWS Access Key ID",
                    Severity.CRITICAL,
                    new String[]{"AKIA", "ASIA"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"),
                    FindingCategory.SECRET_LEAK,
                    "GitHub Personal Access Token",
                    Severity.CRITICAL,
                    new String[]{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
                    FindingCategory.SECRET_LEAK,
                    "npm Access Token",
                    Severity.CRITICAL,
                    new String[]{"npm_"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])pypi-AgEI[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "PyPI API Token",
                    Severity.CRITICAL,
                    new String[]{"pypi-AgEI"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_.-])SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_.-])"),
                    FindingCategory.SECRET_LEAK,
                    "SendGrid API Key",
                    Severity.CRITICAL,
                    new String[]{"SG."},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("AccountKey=[A-Za-z0-9+/=]{32,}"),
                    FindingCategory.SECRET_LEAK,
                    "Azure Storage Account Key",
                    Severity.CRITICAL,
                    new String[]{"AccountKey="},
                    false,
                    null,
                    14, 4
            ),
            new SecretRule(
                    Pattern.compile("-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
                    FindingCategory.SECRET_LEAK,
                    "Private Key PEM Block",
                    Severity.CRITICAL,
                    new String[]{"-----BEGIN "},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?:postgres|postgresql|mysql|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps)://[^:\\s\"'<>]{1,128}:(?:[^@\\s\"'<>:]|:(?!//)){1,256}@[^\\s\"'<>]{1,512}"),
                    FindingCategory.SECRET_LEAK,
                    "Database Connection String with Credentials",
                    Severity.CRITICAL,
                    new String[]{"://"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("jdbc:[a-z0-9+:]+://[^\\s\"'<>]{1,256}(?:password|pwd)=[^\\s&;\"'<>]{4,}"),
                    FindingCategory.SECRET_LEAK,
                    "JDBC Connection String with Password",
                    Severity.CRITICAL,
                    new String[]{"jdbc:"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "HuggingFace Access Token",
                    Severity.HIGH,
                    new String[]{"hf_"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])"),
                    FindingCategory.SECRET_LEAK,
                    "Twilio API Key",
                    Severity.HIGH,
                    new String[]{"SK"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("\\bBasic\\s+[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])"),
                    FindingCategory.SECRET_LEAK,
                    "HTTP Basic Authentication Credentials",
                    Severity.HIGH,
                    new String[]{"Basic "},
                    false,
                    null,
                    8, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "Google API Key",
                    Severity.HIGH,
                    new String[]{"AIza"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\\d+-[A-Za-z0-9-]+-\\d+-[A-Za-z0-9]+)(?![A-Za-z0-9_-])"),
                    FindingCategory.SECRET_LEAK,
                    "Slack API Token",
                    Severity.HIGH,
                    new String[]{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_.+/=-]*"),
                    FindingCategory.SECRET_LEAK,
                    "JSON Web Token (JWT)",
                    Severity.HIGH,
                    new String[]{"eyJ"},
                    false,
                    null,
                    6, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![0-9-])\\d{4}(?:[ -]?\\d){9,15}(?![0-9-])"),
                    FindingCategory.PII_LEAK,
                    "Payment Card Number (Luhn-Verified)",
                    Severity.HIGH,
                    null,
                    true,
                    DefaultPayloadInspector::isLikelyPaymentCard,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![0-9-])(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}(?![0-9-])"),
                    FindingCategory.PII_LEAK,
                    "US Social Security Number (SSN)",
                    Severity.HIGH,
                    new String[]{"-"},
                    true,
                    null,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])"),
                    FindingCategory.PII_LEAK,
                    "Indian Permanent Account Number (PAN)",
                    Severity.HIGH,
                    null,
                    true,
                    null,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![0-9-])[2-9]\\d{3}(?:[ -]\\d{4}[ -]\\d{4}|\\d{8})(?![0-9-])"),
                    FindingCategory.PII_LEAK,
                    "Indian Aadhaar Number",
                    Severity.HIGH,
                    null,
                    true,
                    DefaultPayloadInspector::isVerhoeffAadhaar,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9])[A-Z]{2}\\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])"),
                    FindingCategory.PII_LEAK,
                    "International Bank Account Number (IBAN)",
                    Severity.HIGH,
                    null,
                    true,
                    DefaultPayloadInspector::isValidIban,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}\\.[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])"),
                    FindingCategory.PII_LEAK,
                    "Email Address",
                    Severity.MEDIUM,
                    new String[]{"@"},
                    false,
                    null,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<!\\d\\.)(?<![A-Za-z0-9_+])\\+\\d{1,3}[ .-]?(?:\\(\\d{2,4}\\)|\\d{2,4})[ .-]\\d{3,4}[ .-]\\d{4}(?!\\.\\d)(?![A-Za-z0-9_])"),
                    FindingCategory.PII_LEAK,
                    "Phone Number",
                    Severity.LOW,
                    new String[]{"+"},
                    true,
                    null,
                    2, 4
            ),
            new SecretRule(
                    Pattern.compile("(?<!\\d\\.)(?<![A-Za-z0-9_-])(?:\\(\\d{3}\\)[ .-]?\\d{3}[ .-]?\\d{4}|(?:1[ .-])?\\d{3}[ .-]\\d{3}[ .-]\\d{4})(?!\\.\\d)(?![A-Za-z0-9_-])"),
                    FindingCategory.PII_LEAK,
                    "Phone Number",
                    Severity.LOW,
                    new String[]{"-", ".", " ", "("},
                    true,
                    null,
                    2, 4
            )
    );

    @Override
    public InspectionReport inspect(InspectableTransaction transaction) {
        byte[] bytes = transaction.payloadBytes();
        boolean truncated = transaction.payloadTruncated();
        List<SecurityFinding> findings = new ArrayList<>();
        Set<SecurityFinding> seen = new HashSet<>();

        Map<String, String> headers = transaction.headers();
        if (headers != null && !headers.isEmpty()) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                String key = entry.getKey();
                String val = entry.getValue();
                if (key != null && !key.isEmpty()) {
                    scanText(key, findings, seen, false);
                }
                if (val != null && !val.isEmpty()) {
                    String normKey = key == null ? "" : key.trim().toLowerCase(Locale.ROOT);
                    boolean isMetadataHeader = METADATA_HEADERS_NO_LOW_PHONE.contains(normKey)
                            || normKey.startsWith("sec-ch-ua");
                    if (!isMetadataHeader) {
                        scanText(val, findings, seen, false);
                    } else {
                        List<SecurityFinding> headerFindings = new ArrayList<>();
                        Set<SecurityFinding> headerSeen = new HashSet<>();
                        scanText(val, headerFindings, headerSeen, false);
                        for (SecurityFinding finding : headerFindings) {
                            if ("Phone Number".equals(finding.description()) && finding.severity() == Severity.LOW) {
                                continue;
                            }
                            if (seen.add(finding)) {
                                findings.add(finding);
                            }
                        }
                    }
                }
            }
        }

        if (bytes == null || bytes.length == 0) {
            return new InspectionReport(!findings.isEmpty(), findings, "{}", truncated);
        }

        if (bytes.length > MAX_INSPECT_BYTES) {
            byte[] bounded = new byte[MAX_INSPECT_BYTES];
            System.arraycopy(bytes, 0, bounded, 0, MAX_INSPECT_BYTES);
            bytes = bounded;
            truncated = true;
        }

        String payloadText = stripLeadingBom(new String(bytes, StandardCharsets.UTF_8));
        scanText(payloadText, findings, seen, true);

        if (PERCENT_HEX.matcher(payloadText).find()) {
            String decodedUrl = urlDecodePermissive(payloadText);
            if (!decodedUrl.equals(payloadText)) {
                scanText(decodedUrl, findings, seen, false);
            }
        }

        String schema = "{\"type\":\"string\"}";
        String trimmed = payloadText.stripLeading();
        boolean looksLikeJson = trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.startsWith("\"");
        boolean hasBackslash = payloadText.indexOf('\\') >= 0;
        if (looksLikeJson) {
            if (hasBackslash) {
                if (scanJsonStringTokens(trimmed, findings, seen)) {
                    truncated = true;
                    String unescaped = decodeRawUnicodeEscapes(trimmed);
                    if (!unescaped.equals(trimmed)) {
                        scanText(unescaped, findings, seen, false);
                    }
                }
            }
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                try {
                    JsonNode root = OBJECT_MAPPER.readTree(trimmed);
                    boolean[] depthExceeded = new boolean[1];
                    JsonNode openApiSchema = toOpenApiSchemaIterative(root, depthExceeded);
                    if (depthExceeded[0]) {
                        truncated = true;
                    }
                    schema = OBJECT_MAPPER.writeValueAsString(openApiSchema);
                } catch (Exception ignored) {
                    truncated = true;
                }
            }
        }

        return new InspectionReport(!findings.isEmpty(), findings, schema, truncated);
    }

    private static String stripLeadingBom(String text) {
        if (text != null && !text.isEmpty() && text.charAt(0) == '\uFEFF') {
            return text.substring(1);
        }
        return text;
    }

    private static boolean scanJsonStringTokens(
            String jsonText,
            List<SecurityFinding> findings,
            Set<SecurityFinding> seen
    ) {
        try (JsonParser parser = OBJECT_MAPPER.getFactory().createParser(jsonText)) {
            JsonToken token;
            while ((token = parser.nextToken()) != null) {
                if (token == JsonToken.FIELD_NAME || token == JsonToken.VALUE_STRING) {
                    String text = parser.getText();
                    if (text != null && !text.isEmpty()) {
                        scanText(text, findings, seen, false);
                    }
                }
            }
            return false;
        } catch (Exception ignored) {
            return true;
        }
    }

    private static String decodeRawUnicodeEscapes(String text) {
        Matcher m = RAW_UNICODE_ESC.matcher(text);
        StringBuilder sb = new StringBuilder(text.length());
        while (m.find()) {
            char ch = (char) Integer.parseInt(m.group(1), 16);
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf(ch)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String urlDecodePermissive(String text) {
        try {
            return URLDecoder.decode(text.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return text;
        }
    }

    private static boolean containsAny(String text, String[] needles) {
        for (String n : needles) {
            if (text.contains(n)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsDigit(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                return true;
            }
        }
        return false;
    }

    private static int severityRank(Severity severity) {
        return switch (severity) {
            case LOW -> 0;
            case MEDIUM -> 1;
            case HIGH -> 2;
            case CRITICAL -> 3;
        };
    }

    private static void acceptFinding(
            List<SecurityFinding> findings,
            Set<SecurityFinding> seen,
            SecurityFinding candidate
    ) {
        if (!seen.add(candidate)) {
            return;
        }
        if (findings.size() < MAX_FINDINGS) {
            findings.add(candidate);
            return;
        }
        int candidateRank = severityRank(candidate.severity());
        int lowestIdx = -1;
        int lowestRank = candidateRank;
        for (int i = 0; i < findings.size(); i++) {
            int r = severityRank(findings.get(i).severity());
            if (r < lowestRank) {
                lowestRank = r;
                lowestIdx = i;
            }
        }
        if (lowestIdx >= 0) {
            findings.set(lowestIdx, candidate);
        }
    }

    private static void scanText(
            String text,
            List<SecurityFinding> findings,
            Set<SecurityFinding> seen,
            boolean scanEntropy
    ) {
        boolean hasDigit = containsDigit(text);
        List<int[]> occupiedSpans = new ArrayList<>();

        for (SecretRule rule : RULES) {
            if (rule.requiresDigit() && !hasDigit) {
                continue;
            }
            if (rule.requiredSubstrings() != null && !containsAny(text, rule.requiredSubstrings())) {
                continue;
            }
            Matcher matcher = rule.pattern().matcher(text);
            while (matcher.find()) {
                int start = matcher.start();
                int end = matcher.end();
                if (rule.category() == FindingCategory.PII_LEAK && overlapsSpan(occupiedSpans, start, end)) {
                    continue;
                }
                String match = matcher.group();
                if (rule.validator() != null && !rule.validator().test(match)) {
                    continue;
                }
                occupiedSpans.add(new int[]{start, end});
                acceptFinding(findings, seen, new SecurityFinding(
                        rule.category(),
                        rule.description(),
                        maskMatch(match, rule.maskPrefix(), rule.maskSuffix()),
                        rule.severity()
                ));
            }
        }

        if (scanEntropy && text.length() >= 20) {
            scanHighEntropy(text, findings, seen, occupiedSpans);
        }
    }

    private static void scanHighEntropy(
            String text,
            List<SecurityFinding> findings,
            Set<SecurityFinding> seen,
            List<int[]> occupiedSpans
    ) {
        Matcher matcher = ENTROPY_TOKEN.matcher(text);
        while (matcher.find()) {
            int start = matcher.start();
            int end = matcher.end();
            int tokLen = end - start;
            if (tokLen < 20 || tokLen > 512 || overlapsSpan(occupiedSpans, start, end)) {
                continue;
            }
            String token = text.substring(start, end);
            if (isEntropyFalsePositive(token)) {
                continue;
            }
            if (HEX_ONLY.matcher(token).matches()) {
                if (HEX_32_LOWER.matcher(token).matches() || isLabeledDigestContext(text, start)) {
                    continue;
                }
                if (shannonEntropy(token) >= 3.6) {
                    acceptFinding(findings, seen, new SecurityFinding(
                            FindingCategory.SECRET_LEAK,
                            "High-Entropy Hex Secret",
                            maskMatch(token, 6, 4),
                            Severity.HIGH
                    ));
                }
                continue;
            }
            if (shannonEntropy(token) >= 4.3 && !isReadableBase64Prose(token)) {
                acceptFinding(findings, seen, new SecurityFinding(
                        FindingCategory.SECRET_LEAK,
                        "High-Entropy Secret Token",
                        maskMatch(token, 4, 4),
                        Severity.HIGH
                ));
            }
        }
    }

    private static boolean isLabeledDigestContext(String text, int start) {
        int ctxStart = Math.max(0, start - 24);
        String prefix = text.substring(ctxStart, start).toLowerCase(Locale.ROOT);
        return prefix.contains("sha256")
                || prefix.contains("sha-256")
                || prefix.contains("sha512")
                || prefix.contains("sha-512")
                || prefix.contains("digest")
                || prefix.contains("checksum")
                || prefix.contains("integrity");
    }

    private static boolean isReadableBase64Prose(String token) {
        if (!token.endsWith("=") && token.length() % 4 != 0) {
            return false;
        }
        try {
            byte[] decoded = token.indexOf('-') >= 0 || token.indexOf('_') >= 0
                    ? Base64.getUrlDecoder().decode(token)
                    : Base64.getDecoder().decode(token);
            if (decoded.length < 4) {
                return false;
            }
            boolean hasSpace = false;
            for (byte b : decoded) {
                int ub = b & 0xFF;
                if (ub == ' ') {
                    hasSpace = true;
                } else if ((ub < 0x20 && ub != '\n' && ub != '\r' && ub != '\t') || ub >= 0x7F) {
                    return false;
                }
            }
            return hasSpace;
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean isEntropyFalsePositive(String token) {
        if (UUID_RE.matcher(token).matches()) {
            return true;
        }
        if (token.startsWith("http_") || token.startsWith("https_") || token.startsWith("urn_")
                || token.startsWith("sha256_") || token.startsWith("sha1_") || token.startsWith("md5_")
                || token.startsWith("pk_live_") || token.startsWith("pk_test_")) {
            return true;
        }
        Set<Character> distinct = new HashSet<>();
        boolean allLower = true;
        boolean allUpper = true;
        boolean allAlpha = true;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            distinct.add(c);
            if (Character.isLetter(c)) {
                if (Character.isUpperCase(c)) allLower = false;
                if (Character.isLowerCase(c)) allUpper = false;
            } else {
                allAlpha = false;
            }
        }
        if (distinct.size() < 8) {
            return true;
        }
        if ((allLower || allUpper) && (token.indexOf('_') >= 0 || token.indexOf('-') >= 0)) {
            return true;
        }
        if (token.indexOf('/') >= 0 && !token.endsWith("=")) {
            return true;
        }
        return allAlpha && shannonEntropy(token) < 4.7;
    }

    private static double shannonEntropy(String token) {
        Map<Character, Integer> counts = new HashMap<>();
        for (int i = 0; i < token.length(); i++) {
            counts.merge(token.charAt(i), 1, Integer::sum);
        }
        double len = token.length();
        double sum = 0.0;
        for (int count : counts.values()) {
            double p = count / len;
            sum -= p * (Math.log(p) / Math.log(2.0));
        }
        return sum;
    }

    private static boolean overlapsSpan(List<int[]> spans, int start, int end) {
        for (int[] s : spans) {
            if (start < s[1] && s[0] < end) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLikelyPaymentCard(String raw) {
        StringBuilder digits = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= '0' && c <= '9') {
                digits.append(c);
            }
        }
        int len = digits.length();
        if (len < 13 || len > 19) {
            return false;
        }
        char first = digits.charAt(0);
        if ("234568".indexOf(first) < 0 && raw.indexOf('-') < 0 && raw.indexOf(' ') < 0) {
            return false;
        }
        int sum = 0;
        boolean dbl = false;
        for (int i = len - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    private static final int[][] VERHOEFF_D = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
            {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
            {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
            {4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
            {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
            {6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
            {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
            {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
            {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
    };
    private static final int[][] VERHOEFF_P = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
            {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
            {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
            {9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
            {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
            {2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
            {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}
    };

    private static boolean isVerhoeffAadhaar(String raw) {
        StringBuilder digits = new StringBuilder(12);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= '0' && c <= '9') {
                digits.append(c);
            }
        }
        if (digits.length() != 12 || "23456789".indexOf(digits.charAt(0)) < 0) {
            return false;
        }
        int c = 0;
        for (int i = 0; i < 12; i++) {
            int digit = digits.charAt(11 - i) - '0';
            c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
        }
        return c == 0;
    }

    private static boolean isValidIban(String raw) {
        String upper = raw.toUpperCase(Locale.ROOT);
        if (upper.length() < 15 || upper.length() > 34) {
            return false;
        }
        String rearranged = upper.substring(4) + upper.substring(0, 4);
        StringBuilder numeric = new StringBuilder(rearranged.length() * 2);
        for (int i = 0; i < rearranged.length(); i++) {
            char c = rearranged.charAt(i);
            if (c >= '0' && c <= '9') {
                numeric.append(c);
            } else if (c >= 'A' && c <= 'Z') {
                numeric.append(c - 'A' + 10);
            } else {
                return false;
            }
        }
        return new BigInteger(numeric.toString()).mod(BigInteger.valueOf(97)).intValue() == 1;
    }

    private static String maskMatch(String secret, int pref, int suf) {
        if (secret == null || secret.length() <= 6) {
            return "***";
        }
        int len = secret.length();
        int maxVisible = Math.max(2, len / 3);
        int prefix = Math.min(pref, Math.max(1, maxVisible / 2));
        int suffix = Math.min(suf, Math.max(0, maxVisible - prefix));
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
        boolean hasDigit = containsDigit(key);
        for (SecretRule rule : RULES) {
            if (rule.requiresDigit() && !hasDigit) continue;
            if (rule.requiredSubstrings() != null && !containsAny(key, rule.requiredSubstrings())) continue;
            if (rule.pattern().matcher(key).find()) {
                return true;
            }
        }
        return false;
    }

    private static JsonNode toOpenApiSchemaIterative(JsonNode root, boolean[] depthExceeded) {
        ObjectNode rootSlot = OBJECT_MAPPER.createObjectNode();
        record Task(JsonNode val, int depth, ObjectNode parentObj, String key, ArrayNode parentArr) {}
        Deque<Task> stack = new ArrayDeque<>();
        stack.push(new Task(root, 0, rootSlot, "root", null));

        while (!stack.isEmpty()) {
            Task t = stack.pop();
            JsonNode curSchema;
            if (t.depth() >= MAX_SCHEMA_DEPTH && (t.val().isObject() || t.val().isArray())) {
                depthExceeded[0] = true;
                curSchema = OBJECT_MAPPER.createObjectNode();
            } else if (t.val().isObject()) {
                ObjectNode objNode = OBJECT_MAPPER.createObjectNode();
                objNode.put("type", "object");
                ObjectNode props = objNode.putObject("properties");
                Iterator<Map.Entry<String, JsonNode>> fields = t.val().fields();
                List<Map.Entry<String, JsonNode>> entries = new ArrayList<>();
                while (fields.hasNext()) {
                    entries.add(fields.next());
                }
                for (int i = entries.size() - 1; i >= 0; i--) {
                    Map.Entry<String, JsonNode> e = entries.get(i);
                    String safeKey = isSensitivePropertyName(e.getKey()) ? "<redacted_key>" : e.getKey();
                    stack.push(new Task(e.getValue(), t.depth() + 1, props, safeKey, null));
                }
                curSchema = objNode;
            } else if (t.val().isArray()) {
                ObjectNode arrNode = OBJECT_MAPPER.createObjectNode();
                arrNode.put("type", "array");
                if (t.val().isEmpty()) {
                    arrNode.putObject("items").put("type", "string");
                } else {
                    int sampleCount = Math.min(t.val().size(), MAX_ARRAY_SCHEMA_SAMPLE);
                    JsonNode merged = toOpenApiSchemaIterative(t.val().get(0), depthExceeded);
                    for (int i = 1; i < sampleCount; i++) {
                        merged = mergeSchemas(merged, toOpenApiSchemaIterative(t.val().get(i), depthExceeded));
                    }
                    arrNode.set("items", merged);
                }
                curSchema = arrNode;
            } else if (t.val().isNumber()) {
                ObjectNode n = OBJECT_MAPPER.createObjectNode();
                n.put("type", t.val().isIntegralNumber() ? "integer" : "number");
                curSchema = n;
            } else if (t.val().isBoolean()) {
                ObjectNode b = OBJECT_MAPPER.createObjectNode();
                b.put("type", "boolean");
                curSchema = b;
            } else if (t.val().isNull()) {
                ObjectNode n = OBJECT_MAPPER.createObjectNode();
                n.put("type", "null");
                curSchema = n;
            } else {
                ObjectNode s = OBJECT_MAPPER.createObjectNode();
                s.put("type", "string");
                curSchema = s;
            }

            if (t.parentObj() != null) {
                t.parentObj().set(t.key(), curSchema);
            } else if (t.parentArr() != null) {
                t.parentArr().add(curSchema);
            }
        }
        return rootSlot.get("root");
    }

    private static JsonNode mergeSchemas(JsonNode left, JsonNode right) {
        if (left == null || left.isEmpty()) return right;
        if (right == null || right.isEmpty() || left.equals(right)) return left;
        String lt = left.path("type").asText("");
        String rt = right.path("type").asText("");
        if ("object".equals(lt) && "object".equals(rt)) {
            ObjectNode merged = OBJECT_MAPPER.createObjectNode();
            merged.put("type", "object");
            ObjectNode props = merged.putObject("properties");
            Map<String, JsonNode> allProps = new LinkedHashMap<>();
            left.path("properties").fields().forEachRemaining(e -> allProps.put(e.getKey(), e.getValue()));
            right.path("properties").fields().forEachRemaining(e -> {
                allProps.merge(e.getKey(), e.getValue(), DefaultPayloadInspector::mergeSchemas);
            });
            allProps.forEach(props::set);
            return merged;
        }
        Set<String> types = new LinkedHashSet<>();
        if (!lt.isEmpty()) types.add(lt);
        if (!rt.isEmpty()) types.add(rt);
        if (types.size() <= 1 && !types.isEmpty()) {
            return left;
        }
        ObjectNode union = OBJECT_MAPPER.createObjectNode();
        ArrayNode anyOf = union.putArray("anyOf");
        anyOf.add(left);
        anyOf.add(right);
        return union;
    }

    private record SecretRule(
            Pattern pattern,
            FindingCategory category,
            String description,
            Severity severity,
            String[] requiredSubstrings,
            boolean requiresDigit,
            Predicate<String> validator,
            int maskPrefix,
            int maskSuffix
    ) {}
}
