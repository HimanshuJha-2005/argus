package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;

import java.lang.instrument.Instrumentation;
import java.util.List;
import java.util.Map;

import static net.bytebuddy.matcher.ElementMatchers.hasSuperType;
import static net.bytebuddy.matcher.ElementMatchers.isAbstract;
import static net.bytebuddy.matcher.ElementMatchers.isInterface;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static net.bytebuddy.matcher.ElementMatchers.takesArgument;
import static net.bytebuddy.matcher.ElementMatchers.takesArguments;

/**
 * Java Agent entry point for Argus in-process runtime sensor.
 * Attached via -javaagent:argus-agent.jar at JVM boot.
 */
public final class ArgusAgent {

    public static final int DEFAULT_RING_BUFFER_CAPACITY = 16384;
    public static final long DEFAULT_MAX_BUFFER_BYTES = 64L * 1024L * 1024L;

    private ArgusAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        try {
            // 1. Initialize lock-free ring buffer with slot and 64 MiB byte budgets
            TelemetryRingBuffer<CapturedTransaction> ringBuffer =
                    TelemetryRingBuffer.create(
                            DEFAULT_RING_BUFFER_CAPACITY,
                            DEFAULT_MAX_BUFFER_BYTES,
                            ArgusAgent::estimateTransactionBytes
                    );
            SensorBridge.registerRingBuffer(ringBuffer);

            // 2. Start non-blocking loopback exporter to local Collector (unless disabled for in-process tests)
            String enabledRaw = resolveSetting("argus.exporter.enabled", "ARGUS_EXPORTER_ENABLED", "true");
            if (Boolean.parseBoolean(enabledRaw)) {
                String collectorUrl = resolveSetting(
                        "argus.collector.url",
                        "ARGUS_COLLECTOR_URL",
                        LoopbackCollectorExporter.DEFAULT_COLLECTOR_URL
                );
                String serviceName = resolveSetting(
                        "argus.service.name",
                        "ARGUS_SERVICE_NAME",
                        "argus-java-service"
                );
                LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(ringBuffer, collectorUrl, serviceName);
                exporter.start();
                Runtime.getRuntime().addShutdownHook(new Thread(exporter::stopAndFlush, "argus-shutdown-flush"));
            }

            // 3. Attach ByteBuddy transformation
            buildAgentBuilder().installOn(inst);

            System.out.println("[Argus] Runtime sensor initialized with capacity " + DEFAULT_RING_BUFFER_CAPACITY);
        } catch (Throwable t) {
            SensorBridge.reset();
            System.err.println("[Argus] Runtime sensor disabled due to initialization error: " + t.getMessage());
        }
    }

    private static String resolveSetting(String propKey, String envKey, String fallback) {
        String prop = System.getProperty(propKey);
        if (prop != null && !prop.isBlank()) {
            return prop.trim();
        }
        String env = System.getenv(envKey);
        if (env != null && !env.isBlank()) {
            return env.trim();
        }
        return fallback;
    }

    static int estimateTransactionBytes(CapturedTransaction tx) {
        if (tx == null) {
            return 0;
        }
        long total = 0L;
        if (tx.requestPayload() != null) total += tx.requestPayload().length;
        if (tx.responsePayload() != null) total += tx.responsePayload().length;
        total += estimateStringBytes(tx.httpMethod());
        total += estimateStringBytes(tx.routeTemplate());
        total += estimateStringBytes(tx.path());
        total += estimateStringBytes(tx.principalId());
        total += estimateMapBytes(tx.requestHeaders());
        total += estimateMapBytes(tx.responseHeaders());
        List<String> roles = tx.roles();
        if (roles != null) {
            for (String role : roles) {
                total += estimateStringBytes(role);
            }
        }
        return (int) Math.min(Integer.MAX_VALUE, total);
    }

    private static long estimateStringBytes(String s) {
        return s == null ? 0L : s.length() * 2L;
    }

    private static long estimateMapBytes(Map<String, String> map) {
        if (map == null || map.isEmpty()) {
            return 0L;
        }
        long total = 0L;
        for (Map.Entry<String, String> entry : map.entrySet()) {
            total += estimateStringBytes(entry.getKey());
            total += estimateStringBytes(entry.getValue());
        }
        return total;
    }

    public static AgentBuilder buildAgentBuilder() {
        return new AgentBuilder.Default()
                .ignore(nameStartsWith("java.")
                        .or(nameStartsWith("javax."))
                        .or(nameStartsWith("jdk."))
                        .or(nameStartsWith("sun."))
                        .or(nameStartsWith("net.bytebuddy."))
                        .or(nameStartsWith("org.mockito."))
                        .or(nameStartsWith("io.argus.agent.")))
                .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
                .with(AgentBuilder.Listener.StreamWriting.toSystemError().withErrorsOnly())
                .type(named("org.springframework.web.servlet.DispatcherServlet"))
                .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                        builder.method(
                                        named("doDispatch")
                                                .and(takesArguments(2))
                                                .and(takesArgument(0, named("jakarta.servlet.http.HttpServletRequest")))
                                                .and(takesArgument(1, named("jakarta.servlet.http.HttpServletResponse")))
                                )
                                .intercept(Advice.to(DispatcherServletAdvice.class))
                )
                .type(hasSuperType(named("jakarta.servlet.Filter"))
                        .and(not(isInterface())))
                .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                        builder.method(
                                        named("doFilter")
                                                .and(takesArguments(3))
                                                .and(takesArgument(0, named("jakarta.servlet.ServletRequest")))
                                                .and(takesArgument(1, named("jakarta.servlet.ServletResponse")))
                                                .and(takesArgument(2, named("jakarta.servlet.FilterChain")))
                                                .and(not(isAbstract()))
                                )
                                .intercept(Advice.to(DispatcherServletAdvice.class))
                )
                .type(hasSuperType(named("jakarta.servlet.http.HttpServlet"))
                        .and(not(isInterface())))
                .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                        builder.method(
                                        named("service")
                                                .and(takesArguments(2))
                                                .and(takesArgument(0, named("jakarta.servlet.http.HttpServletRequest")))
                                                .and(takesArgument(1, named("jakarta.servlet.http.HttpServletResponse")))
                                                .and(not(isAbstract()))
                                )
                                .intercept(Advice.to(DispatcherServletAdvice.class))
                );
    }
}
