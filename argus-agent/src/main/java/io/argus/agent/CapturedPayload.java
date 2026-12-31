package io.argus.agent;

/**
 * Pure-JDK bridge interface shared between the agent classloader and target application classloaders.
 */
public interface CapturedPayload {

    byte[] capturedBytes();

    boolean isPayloadTruncated();

    default int reservedBytes() {
        return 0;
    }

    default int consumeReservedBytes() {
        return reservedBytes();
    }
}
