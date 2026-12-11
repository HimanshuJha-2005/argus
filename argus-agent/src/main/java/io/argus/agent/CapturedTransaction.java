package io.argus.agent;

import java.util.List;
import java.util.Map;

/**
 * Clean data record representing an observed HTTP transaction at the bytecode boundary,
 * conforming to docs/spec/0001-java-runtime-sensor.md.
 */
public record CapturedTransaction(
        String httpMethod,
        String routeTemplate,
        String path,
        int statusCode,
        long durationNanos,
        String principalId,
        List<String> roles,
        Map<String, String> requestHeaders,
        Map<String, String> responseHeaders,
        byte[] requestPayload,
        byte[] responsePayload,
        boolean payloadTruncated
) {
    public CapturedTransaction {
        if (httpMethod == null) httpMethod = "UNKNOWN";
        if (routeTemplate == null) routeTemplate = "/unknown";
        if (path == null) path = "/unknown";
        principalId = principalId == null ? "" : principalId;
        roles = roles == null ? List.of() : List.copyOf(roles);
        requestHeaders = requestHeaders == null ? Map.of() : Map.copyOf(requestHeaders);
        responseHeaders = responseHeaders == null ? Map.of() : Map.copyOf(responseHeaders);
        requestPayload = requestPayload == null ? new byte[0] : requestPayload.clone();
        responsePayload = responsePayload == null ? new byte[0] : responsePayload.clone();
    }

    public CapturedTransaction(
            String httpMethod,
            String routeTemplate,
            String path,
            int statusCode,
            long durationNanos
    ) {
        this(
                httpMethod,
                routeTemplate,
                path,
                statusCode,
                durationNanos,
                "",
                List.of(),
                Map.of(),
                Map.of(),
                new byte[0],
                new byte[0],
                false
        );
    }
}
