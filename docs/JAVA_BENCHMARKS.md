# Argus Java Runtime Sensor Benchmarks

Measured locally on Spring Boot 3.4.5 / Java 21 (`argus-sample-0.1.0-SNAPSHOT.jar`) using `scripts/run_java_benchmark.py` (`200` warm-up + `2,000` sequential `GET /api/v1/orders/{id}` and `POST /api/v1/users/{id}` requests).

## Measured Latency & Collector Ingestion

| Mode | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (RPS) | Collector Ingest |
| --- | ---: | ---: | ---: | ---: | --- |
| Baseline (no `-javaagent`) | 19.433 | 34.974 | 38.563 | 44.3 | — |
| With `-javaagent:argus-agent.jar` | 19.632 | 36.080 | 39.557 | 45.2 | `2` endpoints, `0` dropped |

- **Observed End-to-End Request Delta:** `+0.199ms` at p50, `+0.994ms` at p99.
- **Sensor Duration Reported (`DispatcherServlet` internal):** `12.219ms` p99 under full `2,000`-request sustained CPU load (reflective Servlet method lookups can be cached per class in a future pass to push this under `0.3ms`).
- **Live Fat-JAR Verification (`-javaagent` $\rightarrow$ Collector `:4319`):** Confirmed `3` endpoints captured (`GET /api/v1/orders/{orderId}`, `GET /api/v1/internal/dump`, `POST /api/v1/users/{userId}`), request/response OpenAPI 3.1 schemas inferred cleanly, and `SECRET_LEAK` (`CRITICAL`, `sk_liv...8124`) flagged in `/v1/alerts` with `0` dropped events.
