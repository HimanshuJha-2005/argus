# Specification: Component 2 — Python Runtime Sensor (ASGI)

* **Status**: Approved
* **Context**: `argus-sensor-python`
* **Target Runtimes**: Python 3.11+ (FastAPI, Starlette, ASGI 3.0)
* **Compliance**: [GLOSSARY.md](../../GLOSSARY.md), [AGENTS.md](../../AGENTS.md)

---

## 1. Scope & System Seam

The **Runtime Sensor** (`ArgusASGIMiddleware`) attaches in-process to any ASGI 3.0 web application (FastAPI / Starlette HTTP and WebSockets). It captures transactions post-TLS, extracts framework **Route Templates**, tees request/response bodies up to `256 KB` L1 / `2 MB` L2 without blocking streaming, and offloads structured **Telemetry Events** to the local **Collector** (`127.0.0.1:4319` / `/tmp/argus.sock`).

## 2. Telemetry Event Wire Schema (14 Fields)

All emitted **Telemetry Events** conform to the canonical wire schema:
1. `event_id` (UUID4 string)
2. `timestamp_epoch_ms` (int)
3. `duration_nanos` (int)
4. `http_method` (str)
5. `route_template` (str — e.g. `/api/v1/orders/{order_id}`)
6. `path` (str — literal request URI, e.g. `/api/v1/orders/ord_998124`)
7. `response_status` (int)
8. `principal_id` (str)
9. `roles` (list[str])
10. `request_headers` (dict[str, str])
11. `response_headers` (dict[str, str])
12. `request_payload` (bytes / UTF-8 text, adaptive `256 KB` L1 / `2 MB` L2 cap)
13. `response_payload` (bytes / UTF-8 text, adaptive `256 KB` L1 / `2 MB` L2 cap)
14. `payload_truncated` (bool)

## 3. Fail-Safe Invariants

1. **Zero-Blocking Buffer**: Bounded buffer (default 16,384 slots). On saturation, events are dropped immediately and `dropped_events_total` increments atomically; request threads/coroutines never block.
2. **Silent Failure**: Exceptions inside sensor capture or offload are suppressed (`try/except Exception`) and never propagate to the host application.
3. **Circuit Breaker**: After 50 consecutive export failures, the exporter transitions to `BYPASS_MODE` for 60 seconds before probing again.
4. **Local-First Isolation**: Emits strictly to `/tmp/argus.sock` or `127.0.0.1:4319`.
