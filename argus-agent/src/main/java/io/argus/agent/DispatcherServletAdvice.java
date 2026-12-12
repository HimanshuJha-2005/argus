package io.argus.agent;

import io.argus.agent.ArgusPayloadWrappers.ArgusRequestWrapper;
import io.argus.agent.ArgusPayloadWrappers.ArgusResponseWrapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.bytebuddy.asm.Advice;

import java.security.Principal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * ByteBuddy advice applied to Spring's DispatcherServlet.doDispatch.
 * Captures Route Templates, redacted headers, auth context, and bounded 64 KB payloads.
 */
public final class DispatcherServletAdvice {

    public static final String BEST_MATCHING_PATTERN_ATTR =
            "org.springframework.web.servlet.HandlerMapping.bestMatchingPattern";

    private static final String REDACTED = "[REDACTED]";

    private DispatcherServletAdvice() {}

    @Advice.OnMethodEnter(suppress = Throwable.class)
    public static long onEnter(
            @Advice.Argument(value = 0, readOnly = false) HttpServletRequest request,
            @Advice.Argument(value = 1, readOnly = false) HttpServletResponse response
    ) {
        if (request != null && !(request instanceof ArgusRequestWrapper)) {
            request = new ArgusRequestWrapper(request);
        }
        if (response != null && !(response instanceof ArgusResponseWrapper)) {
            response = new ArgusResponseWrapper(response);
        }
        return System.nanoTime();
    }

    @Advice.OnMethodExit(onThrowable = Throwable.class, suppress = Throwable.class)
    public static void onExit(
            @Advice.Enter long startNanos,
            @Advice.Argument(0) HttpServletRequest request,
            @Advice.Argument(1) HttpServletResponse response
    ) {
        if (request == null || response == null) {
            return;
        }

        byte[] reqBytes = new byte[0];
        boolean reqTruncated = false;
        if (request instanceof ArgusRequestWrapper reqWrapper) {
            reqBytes = reqWrapper.capturedBytes();
            reqTruncated = reqWrapper.isPayloadTruncated();
        }

        byte[] respBytes = new byte[0];
        boolean respTruncated = false;
        if (response instanceof ArgusResponseWrapper respWrapper) {
            respBytes = respWrapper.capturedBytes();
            respTruncated = respWrapper.isPayloadTruncated();
        }

        emitCaptured(startNanos, request, response, reqBytes, respBytes, reqTruncated || respTruncated);
    }

    public static void emitCaptured(
            long startNanos,
            HttpServletRequest request,
            HttpServletResponse response,
            byte[] reqBytes,
            byte[] respBytes,
            boolean payloadTruncated
    ) {
        long durationNanos = Math.max(0L, System.nanoTime() - startNanos);
        String method = request.getMethod();
        String path = request.getRequestURI();

        Object patternAttr = request.getAttribute(BEST_MATCHING_PATTERN_ATTR);
        String routeTemplate = (patternAttr != null && !patternAttr.toString().isBlank())
                ? patternAttr.toString()
                : "/_unmatched";

        int status = response.getStatus();

        Map<String, String> reqHeaders = extractRequestHeaders(request);
        Map<String, String> respHeaders = extractResponseHeaders(response);
        String principalId = extractPrincipalId(request);
        List<String> roles = extractRoles(request);

        SensorBridge.emitTransaction(
                method,
                routeTemplate,
                path,
                status,
                durationNanos,
                principalId,
                roles,
                reqHeaders,
                respHeaders,
                reqBytes,
                respBytes,
                payloadTruncated
        );
    }

    private static Map<String, String> extractRequestHeaders(HttpServletRequest request) {
        Enumeration<String> names = request.getHeaderNames();
        if (names == null) {
            return Map.of();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        while (names.hasMoreElements()) {
            String rawName = names.nextElement();
            if (rawName == null) continue;
            String key = rawName.toLowerCase(Locale.ROOT);
            String val = request.getHeader(rawName);
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : (val != null ? val : ""));
        }
        return sanitized;
    }

    private static Map<String, String> extractResponseHeaders(HttpServletResponse response) {
        Collection<String> names = response.getHeaderNames();
        if (names == null || names.isEmpty()) {
            return Map.of();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        for (String rawName : names) {
            if (rawName == null) continue;
            String key = rawName.toLowerCase(Locale.ROOT);
            String val = response.getHeader(rawName);
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : (val != null ? val : ""));
        }
        return sanitized;
    }

    private static String extractPrincipalId(HttpServletRequest request) {
        Principal principal = request.getUserPrincipal();
        if (principal != null && principal.getName() != null && !principal.getName().isBlank()) {
            return principal.getName();
        }
        if (!Boolean.getBoolean("argus.trust.identity.headers")) {
            return "";
        }
        String headerPrincipal = request.getHeader("x-principal-id");
        if (headerPrincipal == null) {
            headerPrincipal = request.getHeader("X-Principal-Id");
        }
        return headerPrincipal != null ? headerPrincipal : "";
    }

    private static List<String> extractRoles(HttpServletRequest request) {
        if (!Boolean.getBoolean("argus.trust.identity.headers")) {
            return List.of();
        }
        String rawRoles = request.getHeader("x-principal-roles");
        if (rawRoles == null) {
            rawRoles = request.getHeader("X-Principal-Roles");
        }
        if (rawRoles == null || rawRoles.isBlank()) {
            return List.of();
        }
        String[] parts = rawRoles.split(",");
        List<String> roles = new ArrayList<>(parts.length);
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                roles.add(trimmed);
            }
        }
        return roles;
    }

    private static boolean isSensitiveHeader(String lowerKey) {
        return lowerKey.equals("authorization")
                || lowerKey.equals("proxy-authorization")
                || lowerKey.equals("cookie")
                || lowerKey.equals("set-cookie")
                || lowerKey.equals("x-api-key")
                || lowerKey.contains("token")
                || lowerKey.contains("secret")
                || lowerKey.contains("password")
                || lowerKey.contains("passwd")
                || lowerKey.contains("credential")
                || lowerKey.contains("private-key")
                || lowerKey.contains("apikey")
                || lowerKey.contains("session")
                || lowerKey.contains("auth")
                || lowerKey.contains("bearer")
                || lowerKey.contains("jwt");
    }
}
