package io.argus.core.inspection;

import java.util.Map;

/**
 * An HTTP transaction observed at the runtime sensor boundary.
 */
public record InspectableTransaction(
        String httpMethod,
        String routeTemplate,
        Map<String, String> headers,
        byte[] payloadBytes,
        int statusCode,
        boolean payloadTruncated
) {
    public static final int L1_PAYLOAD_BYTES = 262_144;
    public static final int MAX_PAYLOAD_BYTES = 2_097_152;

    public InspectableTransaction {
        if (httpMethod == null || httpMethod.isBlank()) {
            throw new IllegalArgumentException("httpMethod must not be blank");
        }
        if (routeTemplate == null || routeTemplate.isBlank()) {
            throw new IllegalArgumentException("routeTemplate must not be blank");
        }
        headers = headers == null ? Map.of() : Map.copyOf(headers);
        if (payloadBytes == null) {
            payloadBytes = new byte[0];
        } else if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
            byte[] bounded = new byte[MAX_PAYLOAD_BYTES];
            System.arraycopy(payloadBytes, 0, bounded, 0, MAX_PAYLOAD_BYTES);
            payloadBytes = bounded;
            payloadTruncated = true;
        } else {
            payloadBytes = payloadBytes.clone();
        }
    }

    public InspectableTransaction(
            String httpMethod,
            String routeTemplate,
            Map<String, String> headers,
            byte[] payloadBytes,
            int statusCode
    ) {
        this(httpMethod, routeTemplate, headers, payloadBytes, statusCode, false);
    }
}
