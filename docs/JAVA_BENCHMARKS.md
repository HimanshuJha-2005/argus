# Argus Java Runtime Sensor Benchmarks

Measured locally on Spring Boot 3.4.5 / Java 21 (`argus-sample-0.1.0-SNAPSHOT.jar`) using `scripts/run_java_benchmark.py` (`200` warm-up + `2,000` sequential `GET /api/v1/orders/{id}` and `POST /api/v1/users/{id}` requests).

## Measured Latency & Collector Ingestion

| Mode | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (RPS) | Collector Ingest |
| --- | ---: | ---: | ---: | ---: | --- |
| Baseline (no `-javaagent`) | 14.879 | 28.568 | 31.030 | 59.0 | — |
| With `-javaagent:argus-agent.jar` | 14.366 | 27.347 | 30.026 | 60.8 | `2` endpoints, `0` dropped |

- **Observed End-to-End Request Delta:** `-0.513ms` at p50, `-1.004ms` at p99 (within single-host sequential Windows loopback variance; `ClassValue` reflection caching enabled in `DispatcherServletAdvice` and `ServletWrapperBridge`).
- **Wrapped `DispatcherServlet.doDispatch` Duration (`sensor_p99`):** `10.524ms` at p99 (measures end-to-end Servlet dispatch, controller execution, JSON serialization, and ring-buffer capture together).
- **Live Fat-JAR Verification (`-javaagent` $\rightarrow$ Collector `:4319`):** Confirmed `3` endpoints captured (`GET /api/v1/orders/{orderId}`, `GET /api/v1/internal/dump`, `POST /api/v1/users/{userId}`), request/response OpenAPI 3.1 schemas inferred cleanly, and `SECRET_LEAK` (`CRITICAL`, `sk_liv...8124`) flagged in `/v1/alerts` with `0` dropped events.
