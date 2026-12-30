package io.argus.agent;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bridges Servlet wrapper loading across Spring Boot LaunchedClassLoader and AppClassLoader.
 * Defines ArgusPayloadWrappers inside a child classloader of the application's Servlet classloader
 * so nested BOOT-INF/lib jakarta.servlet classes resolve cleanly without --add-opens.
 */
public final class ServletWrapperBridge {

    private static final String WRAPPERS_CLASS = "io.argus.agent.ArgusPayloadWrappers";
    private static final String REQ_WRAPPER_CLASS = WRAPPERS_CLASS + "$ArgusRequestWrapper";
    private static final String RESP_WRAPPER_CLASS = WRAPPERS_CLASS + "$ArgusResponseWrapper";
    private static final String SERVLET_REQ_IFACE = "jakarta.servlet.http.HttpServletRequest";
    private static final String SERVLET_RESP_IFACE = "jakarta.servlet.http.HttpServletResponse";

    private static final AtomicLong WRAPPER_FAILURES = new AtomicLong(0L);
    private static final ClassValue<WrapperConstructors> CACHE = new ClassValue<>() {
        @Override
        protected WrapperConstructors computeValue(Class<?> type) {
            return createConstructors(type.getClassLoader());
        }
    };

    private ServletWrapperBridge() {}

    public static long wrapperFailureCount() {
        return WRAPPER_FAILURES.get();
    }

    public static Object wrapRequest(Object request) {
        if (request == null || request instanceof CapturedPayload) {
            return request;
        }
        try {
            return CACHE.get(request.getClass()).reqCtor.newInstance(request);
        } catch (Throwable ignored) {
            WRAPPER_FAILURES.incrementAndGet();
            return request;
        }
    }

    public static Object wrapResponse(Object response) {
        if (response == null || response instanceof CapturedPayload) {
            return response;
        }
        try {
            return CACHE.get(response.getClass()).respCtor.newInstance(response);
        } catch (Throwable ignored) {
            WRAPPER_FAILURES.incrementAndGet();
            return response;
        }
    }

    private static WrapperConstructors createConstructors(ClassLoader targetCl) {
        ClassLoader effectiveCl = targetCl != null ? targetCl : ServletWrapperBridge.class.getClassLoader();
        try {
            ChildOnlyWrapperClassLoader loader = new ChildOnlyWrapperClassLoader(
                    effectiveCl,
                    ServletWrapperBridge.class.getClassLoader()
            );
            Class<?> reqCls = Class.forName(REQ_WRAPPER_CLASS, true, loader);
            Class<?> respCls = Class.forName(RESP_WRAPPER_CLASS, true, loader);
            Class<?> reqIface = Class.forName(SERVLET_REQ_IFACE, false, effectiveCl);
            Class<?> respIface = Class.forName(SERVLET_RESP_IFACE, false, effectiveCl);
            Constructor<?> reqCtor = reqCls.getDeclaredConstructor(reqIface);
            Constructor<?> respCtor = respCls.getDeclaredConstructor(respIface);
            reqCtor.setAccessible(true);
            respCtor.setAccessible(true);
            return new WrapperConstructors(reqCtor, respCtor);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize Servlet wrapper bridge", e);
        }
    }

    private record WrapperConstructors(Constructor<?> reqCtor, Constructor<?> respCtor) {}

    private static final class ChildOnlyWrapperClassLoader extends ClassLoader {
        private final ClassLoader bytecodeSource;

        ChildOnlyWrapperClassLoader(ClassLoader targetParent, ClassLoader bytecodeSource) {
            super(targetParent);
            this.bytecodeSource = bytecodeSource;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (name.startsWith(WRAPPERS_CLASS)) {
                synchronized (getClassLoadingLock(name)) {
                    Class<?> loaded = findLoadedClass(name);
                    if (loaded == null) {
                        loaded = defineFromAgentJar(name);
                    }
                    if (resolve) {
                        resolveClass(loaded);
                    }
                    return loaded;
                }
            }
            try {
                return super.loadClass(name, resolve);
            } catch (ClassNotFoundException e) {
                if (name.startsWith("io.argus.agent.")) {
                    return bytecodeSource.loadClass(name);
                }
                throw e;
            }
        }

        private Class<?> defineFromAgentJar(String name) throws ClassNotFoundException {
            String path = name.replace('.', '/') + ".class";
            try (InputStream in = bytecodeSource.getResourceAsStream(path)) {
                if (in == null) {
                    throw new ClassNotFoundException(name);
                }
                ByteArrayOutputStream out = new ByteArrayOutputStream(2048);
                byte[] buf = new byte[1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                byte[] bytes = out.toByteArray();
                return defineClass(name, bytes, 0, bytes.length);
            } catch (IOException e) {
                throw new ClassNotFoundException(name, e);
            }
        }
    }
}
