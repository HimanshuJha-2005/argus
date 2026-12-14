package io.argus.agent;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Bridges Servlet wrapper loading across Spring Boot LaunchedClassLoader and AppClassLoader.
 * Defines ArgusPayloadWrappers inside a child classloader of the application's Servlet classloader
 * so nested BOOT-INF/lib jakarta.servlet classes resolve cleanly without --add-opens.
 */
public final class ServletWrapperBridge {

    private static final String WRAPPERS_CLASS = "io.argus.agent.ArgusPayloadWrappers";
    private static final String REQ_WRAPPER_CLASS = WRAPPERS_CLASS + "$ArgusRequestWrapper";
    private static final String RESP_WRAPPER_CLASS = WRAPPERS_CLASS + "$ArgusResponseWrapper";

    private static final Map<ClassLoader, WrapperConstructors> CACHE = new ConcurrentHashMap<>();

    private ServletWrapperBridge() {}

    public static Object wrapRequest(Object request) {
        if (request == null || request instanceof CapturedPayload) {
            return request;
        }
        try {
            return constructorsFor(request.getClass().getClassLoader()).reqCtor.newInstance(request);
        } catch (Throwable ignored) {
            return request;
        }
    }

    public static Object wrapResponse(Object response) {
        if (response == null || response instanceof CapturedPayload) {
            return response;
        }
        try {
            return constructorsFor(response.getClass().getClassLoader()).respCtor.newInstance(response);
        } catch (Throwable ignored) {
            return response;
        }
    }

    private static WrapperConstructors constructorsFor(ClassLoader targetCl) {
        ClassLoader key = targetCl != null ? targetCl : ServletWrapperBridge.class.getClassLoader();
        return CACHE.computeIfAbsent(key, ServletWrapperBridge::createConstructors);
    }

    private static WrapperConstructors createConstructors(ClassLoader targetCl) {
        try {
            ChildOnlyWrapperClassLoader loader = new ChildOnlyWrapperClassLoader(
                    targetCl,
                    ServletWrapperBridge.class.getClassLoader()
            );
            Class<?> reqCls = Class.forName(REQ_WRAPPER_CLASS, true, loader);
            Class<?> respCls = Class.forName(RESP_WRAPPER_CLASS, true, loader);
            Constructor<?> reqCtor = reqCls.getDeclaredConstructors()[0];
            Constructor<?> respCtor = respCls.getDeclaredConstructors()[0];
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
