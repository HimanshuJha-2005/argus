package io.argus.agent;

import net.bytebuddy.asm.Advice;
import net.bytebuddy.implementation.bytecode.assign.Assigner;

import java.lang.reflect.Method;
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
 * Uses pure Object signatures at the agent classloader boundary so Spring Boot fat-JARs
 * (LaunchedClassLoader) never encounter NoClassDefFoundError on nested jakarta.servlet classes.
 */
public final class DispatcherServletAdvice {

    public static final String BEST_MATCHING_PATTERN_ATTR =
            "org.springframework.web.servlet.HandlerMapping.bestMatchingPattern";

    private static final String REDACTED = "[REDACTED]";
    private static final String SECURITY_CONTEXT_HOLDER_CLASS =
            "org.springframework.security.core.context.SecurityContextHolder";

    private DispatcherServletAdvice() {}

    @Advice.OnMethodEnter(suppress = Throwable.class)
    public static long onEnter(
            @Advice.Argument(value = 0, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object request,
            @Advice.Argument(value = 1, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object response
    ) {
        if (request != null && !(request instanceof CapturedPayload)) {
            request = ServletWrapperBridge.wrapRequest(request);
        }
        if (response != null && !(response instanceof CapturedPayload)) {
            response = ServletWrapperBridge.wrapResponse(response);
        }
        return System.nanoTime();
    }

    @Advice.OnMethodExit(onThrowable = Throwable.class, suppress = Throwable.class)
    public static void onExit(
            @Advice.Enter long startNanos,
            @Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object request,
            @Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object response
    ) {
        if (request == null || response == null) {
            return;
        }

        byte[] reqBytes = new byte[0];
        boolean reqTruncated = false;
        if (request instanceof CapturedPayload reqWrapper) {
            reqBytes = reqWrapper.capturedBytes();
            reqTruncated = reqWrapper.isPayloadTruncated();
        }

        byte[] respBytes = new byte[0];
        boolean respTruncated = false;
        if (response instanceof CapturedPayload respWrapper) {
            respBytes = respWrapper.capturedBytes();
            respTruncated = respWrapper.isPayloadTruncated();
        }

        emitCaptured(startNanos, request, response, reqBytes, respBytes, reqTruncated || respTruncated);
    }

    public static void emitCaptured(
            long startNanos,
            Object request,
            Object response,
            byte[] reqBytes,
            byte[] respBytes,
            boolean payloadTruncated
    ) {
        long durationNanos = Math.max(0L, System.nanoTime() - startNanos);
        String method = invokeString(request, "getMethod", "GET");
        String path = invokeString(request, "getRequestURI", "/unknown");

        Object patternAttr = invokeWithArg(request, "getAttribute", String.class, BEST_MATCHING_PATTERN_ATTR);
        String routeTemplate = (patternAttr != null && !patternAttr.toString().isBlank())
                ? patternAttr.toString()
                : "/_unmatched";

        int status = invokeInt(response, "getStatus", 200);

        Map<String, String> reqHeaders = extractRequestHeaders(request);
        Map<String, String> respHeaders = extractResponseHeaders(response);
        SecurityContextInfo auth = extractSecurityContext(request);

        SensorBridge.emitTransaction(
                method,
                routeTemplate,
                path,
                status,
                durationNanos,
                auth.principalId,
                auth.roles,
                reqHeaders,
                respHeaders,
                reqBytes,
                respBytes,
                payloadTruncated
        );
    }

    private record SecurityContextInfo(String principalId, List<String> roles) {}

    private static SecurityContextInfo extractSecurityContext(Object request) {
        String principalId = "";
        List<String> roles = List.of();

        // 1. Check Spring SecurityContextHolder reflectively on target classloader
        try {
            ClassLoader cl = request.getClass().getClassLoader();
            Class<?> holderCls = Class.forName(SECURITY_CONTEXT_HOLDER_CLASS, false, cl);
            Object ctx = holderCls.getMethod("getContext").invoke(null);
            if (ctx != null) {
                Object auth = ctx.getClass().getMethod("getAuthentication").invoke(ctx);
                if (auth != null) {
                    Object nameObj = auth.getClass().getMethod("getName").invoke(auth);
                    if (nameObj != null && !nameObj.toString().isBlank()) {
                        principalId = nameObj.toString();
                    }
                    Object authsObj = auth.getClass().getMethod("getAuthorities").invoke(auth);
                    if (authsObj instanceof Collection<?> authorities && !authorities.isEmpty()) {
                        List<String> extracted = new ArrayList<>(authorities.size());
                        for (Object ga : authorities) {
                            if (ga != null) {
                                Object roleObj = ga.getClass().getMethod("getAuthority").invoke(ga);
                                if (roleObj != null && !roleObj.toString().isBlank()) {
                                    extracted.add(roleObj.toString());
                                }
                            }
                        }
                        roles = extracted;
                    }
                }
            }
        } catch (Throwable ignored) {
            // Spring Security not present on classpath
        }

        // 2. Fallback strictly to container-authenticated Servlet Principal (ignore spoofable headers)
        if (principalId.isBlank()) {
            Object pObj = invokeNoArg(request, "getUserPrincipal");
            if (pObj instanceof Principal p && p.getName() != null && !p.getName().isBlank()) {
                principalId = p.getName();
            }
        }
        return new SecurityContextInfo(principalId, roles);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> extractRequestHeaders(Object request) {
        Object namesObj = invokeNoArg(request, "getHeaderNames");
        if (!(namesObj instanceof Enumeration<?> names)) {
            return Map.of();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        while (names.hasMoreElements()) {
            Object raw = names.nextElement();
            if (raw == null) continue;
            String rawName = raw.toString();
            String key = rawName.toLowerCase(Locale.ROOT);
            Object valObj = invokeWithArg(request, "getHeader", String.class, rawName);
            String val = valObj != null ? valObj.toString() : "";
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : val);
        }
        return sanitized;
    }

    private static Map<String, String> extractResponseHeaders(Object response) {
        Object namesObj = invokeNoArg(response, "getHeaderNames");
        if (!(namesObj instanceof Collection<?> names) || names.isEmpty()) {
            return Map.of();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        for (Object raw : names) {
            if (raw == null) continue;
            String rawName = raw.toString();
            String key = rawName.toLowerCase(Locale.ROOT);
            Object valObj = invokeWithArg(response, "getHeader", String.class, rawName);
            String val = valObj != null ? valObj.toString() : "";
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : val);
        }
        return sanitized;
    }

    private static String getHeaderIgnoreCase(Object request, String lowerName) {
        Object val = invokeWithArg(request, "getHeader", String.class, lowerName);
        if (val != null) {
            return val.toString();
        }
        Object namesObj = invokeNoArg(request, "getHeaderNames");
        if (namesObj instanceof Enumeration<?> names) {
            while (names.hasMoreElements()) {
                Object raw = names.nextElement();
                if (raw != null && raw.toString().equalsIgnoreCase(lowerName)) {
                    Object found = invokeWithArg(request, "getHeader", String.class, raw.toString());
                    return found != null ? found.toString() : null;
                }
            }
        }
        return null;
    }

    private static Object invokeNoArg(Object target, String methodName) {
        try {
            return findMethod(target, methodName).invoke(target);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object invokeWithArg(Object target, String methodName, Class<?> argType, Object arg) {
        try {
            return findMethod(target, methodName, argType).invoke(target, arg);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Method findMethod(Object target, String methodName, Class<?>... paramTypes)
            throws NoSuchMethodException {
        Class<?> cls = target.getClass();
        for (Class<?> ifc : cls.getInterfaces()) {
            try {
                return ifc.getMethod(methodName, paramTypes);
            } catch (NoSuchMethodException ignored) {}
        }
        Class<?> cur = cls;
        while (cur != null) {
            for (Class<?> ifc : cur.getInterfaces()) {
                try {
                    return ifc.getMethod(methodName, paramTypes);
                } catch (NoSuchMethodException ignored) {}
            }
            cur = cur.getSuperclass();
        }
        return cls.getMethod(methodName, paramTypes);
    }

    private static String invokeString(Object target, String methodName, String fallback) {
        Object res = invokeNoArg(target, methodName);
        return res != null ? res.toString() : fallback;
    }

    private static int invokeInt(Object target, String methodName, int fallback) {
        Object res = invokeNoArg(target, methodName);
        return res instanceof Number n ? n.intValue() : fallback;
    }

    private static boolean isSensitiveHeader(String lowerKey) {
        return lowerKey.equals("authorization")
                || lowerKey.equals("proxy-authorization")
                || lowerKey.equals("cookie")
                || lowerKey.equals("set-cookie")
                || lowerKey.equals("x-api-key")
                || lowerKey.contains("token")
                || lowerKey.contains("secret")
                || lowerKey.contains("password");
    }
}
