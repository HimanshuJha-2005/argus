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
    private static final String SAVED_PATTERN_ATTR = "io.argus.agent.savedBestMatchingPattern";

    private static final String REDACTED = "[REDACTED]";
    private static final String SECURITY_CONTEXT_HOLDER_CLASS =
            "org.springframework.security.core.context.SecurityContextHolder";
    private static final String ANONYMOUS_AUTH_TOKEN_CLASS =
            "org.springframework.security.authentication.AnonymousAuthenticationToken";
    private static final int MAX_CAPTURED_HEADERS = 128;
    private static final int MAX_HEADER_VALUE_LENGTH = 4096;

    private DispatcherServletAdvice() {}

    @Advice.OnMethodEnter(suppress = Throwable.class)
    public static long onEnter(
            @Advice.Argument(value = 0, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object request,
            @Advice.Argument(value = 1, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object response
    ) {
        if (request == null || response == null || request instanceof CapturedPayload) {
            return 0L;
        }
        if (!ServletWrapperBridge.isHttpRequest(request) || !ServletWrapperBridge.isHttpResponse(response)) {
            return 0L;
        }
        long startNanos = System.nanoTime();
        request = ServletWrapperBridge.wrapRequest(request);
        if (!(response instanceof CapturedPayload)) {
            response = ServletWrapperBridge.wrapResponse(response);
        }
        return startNanos == 0L ? 1L : startNanos;
    }

    public static void onExit(long startNanos, Object request, Object response) {
        onExit(startNanos, request, response, null);
    }

    @Advice.OnMethodExit(onThrowable = Throwable.class, suppress = Throwable.class)
    public static void onExit(
            @Advice.Enter long startNanos,
            @Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object request,
            @Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object response,
            @Advice.Thrown Throwable thrown
    ) {
        handleExit(startNanos, request, response, thrown);
    }

    public static void handleExit(long startNanos, Object request, Object response, Throwable thrown) {
        if (request == null || response == null) {
            return;
        }
        if (startNanos == 0L) {
            Object pat = invokeWithArg(request, "getAttribute", String.class, BEST_MATCHING_PATTERN_ATTR);
            if (pat != null && !pat.toString().isBlank()) {
                invokeTwoArg(request, "setAttribute", String.class, Object.class, SAVED_PATTERN_ATTR, pat.toString());
            }
            return;
        }

        Object asyncStarted = invokeNoArg(request, "isAsyncStarted");
        if (Boolean.TRUE.equals(asyncStarted)) {
            if (ServletWrapperBridge.registerAsyncCompletion(
                    request,
                    () -> finalizeCaptured(startNanos, request, response, thrown)
            )) {
                return;
            }
        }
        finalizeCaptured(startNanos, request, response, thrown);
    }

    public static void finalizeCaptured(long startNanos, Object request, Object response, Throwable thrown) {
        int reservedBytes = 0;
        byte[] reqBytes = new byte[0];
        boolean reqTruncated = false;
        if (request instanceof CapturedPayload reqWrapper) {
            reqBytes = reqWrapper.capturedBytes();
            reqTruncated = reqWrapper.isPayloadTruncated();
            reservedBytes += reqWrapper.consumeReservedBytes();
        }

        byte[] respBytes = new byte[0];
        boolean respTruncated = false;
        if (response instanceof CapturedPayload respWrapper) {
            respBytes = respWrapper.capturedBytes();
            respTruncated = respWrapper.isPayloadTruncated();
            reservedBytes += respWrapper.consumeReservedBytes();
        }

        try {
            emitCaptured(startNanos, request, response, reqBytes, respBytes, reqTruncated || respTruncated, thrown);
        } finally {
            SensorBridge.releaseCaptureBytes(reservedBytes);
        }
    }

    public static void emitCaptured(
            long startNanos,
            Object request,
            Object response,
            byte[] reqBytes,
            byte[] respBytes,
            boolean payloadTruncated
    ) {
        emitCaptured(startNanos, request, response, reqBytes, respBytes, payloadTruncated, null);
    }

    public static void emitCaptured(
            long startNanos,
            Object request,
            Object response,
            byte[] reqBytes,
            byte[] respBytes,
            boolean payloadTruncated,
            Throwable thrown
    ) {
        long durationNanos = Math.max(0L, System.nanoTime() - startNanos);
        String method = invokeString(request, "getMethod", "GET");
        String uri = invokeString(request, "getRequestURI", "/unknown");
        String queryString = invokeString(request, "getQueryString", "");
        String path = (queryString != null && !queryString.isEmpty()) ? (uri + "?" + queryString) : uri;

        int status = invokeInt(response, "getStatus", 200);
        if (thrown != null && status < 400) {
            status = 500;
        }

        Object patternAttr = invokeWithArg(request, "getAttribute", String.class, BEST_MATCHING_PATTERN_ATTR);
        if (patternAttr == null || patternAttr.toString().isBlank()) {
            patternAttr = invokeWithArg(request, "getAttribute", String.class, SAVED_PATTERN_ATTR);
        }
        String pattern = patternAttr != null ? patternAttr.toString().trim() : "";
        String routeTemplate;
        if (!pattern.isEmpty() && !(status == 404 && "/**".equals(pattern))) {
            routeTemplate = pattern;
        } else if (status == 404) {
            routeTemplate = "/_unmatched";
        } else {
            routeTemplate = stripMatrixParams(uri);
        }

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

        // 1. Check Spring SecurityContextHolder reflectively (cached per classloader/TCCL)
        try {
            ClassLoader cl = request.getClass().getClassLoader();
            Class<?> holderCls = resolveSecurityHolderClass(cl);
            if (holderCls != null) {
                Object ctx = findCachedMethod(holderCls, "getContext").invoke(null);
                if (ctx != null) {
                    Object auth = findCachedMethod(ctx.getClass(), "getAuthentication").invoke(ctx);
                    if (auth != null && isAuthenticatedSpringAuth(auth)) {
                        Object nameObj = findCachedMethod(auth.getClass(), "getName").invoke(auth);
                        if (nameObj != null && !nameObj.toString().isBlank()) {
                            principalId = nameObj.toString();
                        }
                        Object authsObj = findCachedMethod(auth.getClass(), "getAuthorities").invoke(auth);
                        if (authsObj instanceof Collection<?> authorities && !authorities.isEmpty()) {
                            List<String> extracted = new ArrayList<>(authorities.size());
                            for (Object ga : authorities) {
                                if (ga != null) {
                                    Object roleObj = findCachedMethod(ga.getClass(), "getAuthority").invoke(ga);
                                    if (roleObj != null && !roleObj.toString().isBlank()) {
                                        extracted.add(roleObj.toString());
                                    }
                                }
                            }
                            roles = extracted;
                        }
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
        while (names.hasMoreElements() && sanitized.size() < MAX_CAPTURED_HEADERS) {
            Object raw = names.nextElement();
            if (raw == null) continue;
            String rawName = raw.toString();
            String key = rawName.trim().toLowerCase(Locale.ROOT);
            String val = joinRequestHeaderValues(request, rawName);
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : boundHeaderValue(val));
        }
        return sanitized;
    }

    private static String joinRequestHeaderValues(Object request, String rawName) {
        Object multi = invokeWithArg(request, "getHeaders", String.class, rawName);
        if (multi instanceof Enumeration<?> values) {
            StringBuilder sb = new StringBuilder();
            while (values.hasMoreElements()) {
                Object v = values.nextElement();
                if (v == null) continue;
                if (sb.length() > 0) sb.append(", ");
                sb.append(v);
            }
            if (sb.length() > 0) return sb.toString();
        }
        Object single = invokeWithArg(request, "getHeader", String.class, rawName);
        return single != null ? single.toString() : "";
    }

    private static Map<String, String> extractResponseHeaders(Object response) {
        Object namesObj = invokeNoArg(response, "getHeaderNames");
        if (!(namesObj instanceof Collection<?> names) || names.isEmpty()) {
            return Map.of();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        for (Object raw : names) {
            if (sanitized.size() >= MAX_CAPTURED_HEADERS) break;
            if (raw == null) continue;
            String rawName = raw.toString();
            String key = rawName.trim().toLowerCase(Locale.ROOT);
            String val = joinResponseHeaderValues(response, rawName);
            sanitized.put(key, isSensitiveHeader(key) ? REDACTED : boundHeaderValue(val));
        }
        return sanitized;
    }

    private static String joinResponseHeaderValues(Object response, String rawName) {
        Object multi = invokeWithArg(response, "getHeaders", String.class, rawName);
        if (multi instanceof Collection<?> values && !values.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (Object v : values) {
                if (v == null) continue;
                if (sb.length() > 0) sb.append(", ");
                sb.append(v);
            }
            if (sb.length() > 0) return sb.toString();
        }
        Object single = invokeWithArg(response, "getHeader", String.class, rawName);
        return single != null ? single.toString() : "";
    }

    private static String boundHeaderValue(String value) {
        return value.length() > MAX_HEADER_VALUE_LENGTH ? value.substring(0, MAX_HEADER_VALUE_LENGTH) : value;
    }

    private static boolean isAuthenticatedSpringAuth(Object auth) {
        for (Class<?> cur = auth.getClass(); cur != null; cur = cur.getSuperclass()) {
            if (ANONYMOUS_AUTH_TOKEN_CLASS.equals(cur.getName())) {
                return false;
            }
        }
        try {
            Object res = findCachedMethod(auth.getClass(), "isAuthenticated").invoke(auth);
            return Boolean.TRUE.equals(res);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static final java.util.concurrent.ConcurrentHashMap<String, Method> EMPTY_METHODS =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final ClassValue<java.util.concurrent.ConcurrentHashMap<String, Object>> METHOD_CACHE =
            new ClassValue<>() {
                @Override
                protected java.util.concurrent.ConcurrentHashMap<String, Object> computeValue(Class<?> type) {
                    return new java.util.concurrent.ConcurrentHashMap<>();
                }
            };
    private static final Object MISSING_SENTINEL = new Object();
    private static final java.util.Map<ClassLoader, Object> SECURITY_HOLDER_CACHE =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    private static Class<?> resolveSecurityHolderClass(ClassLoader reqCl) {
        ClassLoader tccl = Thread.currentThread().getContextClassLoader();
        for (ClassLoader candidate : new ClassLoader[]{tccl, reqCl}) {
            if (candidate == null) continue;
            Object cached = SECURITY_HOLDER_CACHE.get(candidate);
            if (cached == MISSING_SENTINEL) continue;
            if (cached instanceof java.lang.ref.WeakReference<?> ref) {
                if (ref.get() instanceof Class<?> cls) {
                    return cls;
                }
            }
            try {
                Class<?> loaded = Class.forName(SECURITY_CONTEXT_HOLDER_CLASS, false, candidate);
                SECURITY_HOLDER_CACHE.put(candidate, new java.lang.ref.WeakReference<>(loaded));
                return loaded;
            } catch (ClassNotFoundException ignored) {
                SECURITY_HOLDER_CACHE.put(candidate, MISSING_SENTINEL);
            }
        }
        return null;
    }

    private static Method findCachedMethod(Class<?> cls, String methodName, Class<?>... paramTypes)
            throws NoSuchMethodException {
        String key = paramTypes.length == 0 ? methodName : methodName + ":" + paramTypes[0].getName();
        java.util.concurrent.ConcurrentHashMap<String, Object> map = METHOD_CACHE.get(cls);
        Object cached = map.get(key);
        if (cached instanceof Method m) {
            return m;
        }
        if (cached == MISSING_SENTINEL) {
            throw new NoSuchMethodException(methodName);
        }
        try {
            Method resolved = resolveMethod(cls, methodName, paramTypes);
            map.putIfAbsent(key, resolved);
            return resolved;
        } catch (NoSuchMethodException e) {
            map.putIfAbsent(key, MISSING_SENTINEL);
            throw e;
        }
    }

    private static Object invokeNoArg(Object target, String methodName) {
        try {
            return findCachedMethod(target.getClass(), methodName).invoke(target);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object invokeWithArg(Object target, String methodName, Class<?> argType, Object arg) {
        try {
            return findCachedMethod(target.getClass(), methodName, argType).invoke(target, arg);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void invokeTwoArg(
            Object target,
            String methodName,
            Class<?> arg1Type,
            Class<?> arg2Type,
            Object arg1,
            Object arg2
    ) {
        try {
            String key = methodName + ":" + arg1Type.getName() + ":" + arg2Type.getName();
            java.util.concurrent.ConcurrentHashMap<String, Object> map = METHOD_CACHE.get(target.getClass());
            Object cached = map.get(key);
            Method m;
            if (cached instanceof Method cm) {
                m = cm;
            } else if (cached == MISSING_SENTINEL) {
                return;
            } else {
                try {
                    m = resolveMethod(target.getClass(), methodName, arg1Type, arg2Type);
                    map.putIfAbsent(key, m);
                } catch (NoSuchMethodException e) {
                    map.putIfAbsent(key, MISSING_SENTINEL);
                    return;
                }
            }
            m.invoke(target, arg1, arg2);
        } catch (Throwable ignored) {
        }
    }

    private static String stripMatrixParams(String uri) {
        if (uri == null || uri.isEmpty() || uri.indexOf(';') < 0) {
            return uri == null || uri.isEmpty() ? "/unknown" : uri;
        }
        StringBuilder sb = new StringBuilder(uri.length());
        int i = 0;
        while (i < uri.length()) {
            char c = uri.charAt(i);
            if (c == ';') {
                while (i < uri.length() && uri.charAt(i) != '/') {
                    i++;
                }
                continue;
            }
            sb.append(c);
            i++;
        }
        String res = sb.toString();
        return res.isEmpty() ? "/" : res;
    }

    private static Method resolveMethod(Class<?> cls, String methodName, Class<?>... paramTypes)
            throws NoSuchMethodException {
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
        if (lowerKey == null || lowerKey.isEmpty()) {
            return false;
        }
        String norm = lowerKey.replace('_', '-');
        return norm.equals("authorization")
                || norm.equals("proxy-authorization")
                || norm.equals("cookie")
                || norm.equals("set-cookie")
                || norm.equals("x-api-key")
                || norm.equals("x-auth-token")
                || norm.equals("x-access-token")
                || norm.equals("x-secret-key")
                || norm.equals("x-amz-security-token")
                || norm.equals("x-csrf-token")
                || norm.equals("x-xsrf-token")
                || norm.equals("www-authenticate")
                || norm.equals("proxy-authenticate")
                || norm.equals("x-session-token")
                || norm.equals("stripe-signature")
                || norm.equals("x-stripe-signature")
                || norm.contains("secret")
                || norm.contains("token")
                || norm.contains("password")
                || norm.contains("passwd")
                || norm.contains("credential")
                || lowerKey.contains("api-key")
                || lowerKey.contains("apikey")
                || lowerKey.contains("private-key")
                || lowerKey.contains("authorization")
                || lowerKey.contains("cookie");
    }
}
