package io.argus.agent;

import io.argus.core.ringbuffer.TelemetryRingBuffer;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;

import java.lang.instrument.Instrumentation;

import static net.bytebuddy.matcher.ElementMatchers.named;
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
        // 1. Initialize lock-free ring buffer with slot and 64 MiB byte budgets
        TelemetryRingBuffer<CapturedTransaction> ringBuffer =
                TelemetryRingBuffer.create(
                        DEFAULT_RING_BUFFER_CAPACITY,
                        DEFAULT_MAX_BUFFER_BYTES,
                        tx -> tx.requestPayload().length + tx.responsePayload().length
                );
        SensorBridge.registerRingBuffer(ringBuffer);

        // 2. Start non-blocking loopback exporter to local Collector (unless disabled for in-process tests)
        if (Boolean.parseBoolean(System.getProperty("argus.exporter.enabled", "true"))) {
            String collectorUrl = System.getProperty(
                    "argus.collector.url",
                    LoopbackCollectorExporter.DEFAULT_COLLECTOR_URL
            );
            String serviceName = System.getProperty("argus.service.name", "argus-java-service");
            LoopbackCollectorExporter exporter = new LoopbackCollectorExporter(ringBuffer, collectorUrl, serviceName);
            exporter.start();
            Runtime.getRuntime().addShutdownHook(new Thread(exporter::stopAndFlush, "argus-shutdown-flush"));
        }

        // 3. Attach ByteBuddy transformation
        buildAgentBuilder().installOn(inst);

        System.out.println("[Argus] Runtime sensor initialized with capacity " + DEFAULT_RING_BUFFER_CAPACITY);
    }

    public static AgentBuilder buildAgentBuilder() {
        return new AgentBuilder.Default()
                .with(AgentBuilder.Listener.StreamWriting.toSystemError().withErrorsOnly())
                .type(named("org.springframework.web.servlet.DispatcherServlet"))
                .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                        builder.method(named("doDispatch").and(takesArguments(2)))
                               .intercept(Advice.to(DispatcherServletAdvice.class))
                );
    }
}
