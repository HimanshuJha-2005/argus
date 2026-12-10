# Shared-System Dependencies for Python Components

This document records ONLY genuine shared-system dependencies required by Vansh's completed or planned Python components in `argus-python/`. No shared Collector, Java, or UI files were modified.

---

## DEP-01: Multi-Observation Schema Accumulation & Status-Partitioned OpenAPI Synthesis

- **Dependency ID**: `DEP-01`
- **Name**: Shared Collector Consumption of Incremental Payload Schema Merging
- **Python component affected**: `argus_python.schema` (`infer_schema_observation`, `merge_json_schemas`, `SchemaAccumulator`)
- **What Vansh's component already provides**: Iterative, depth- and byte-bounded JSON schema inference (`infer_schema_observation`), commutative/order-independent schema merging (`merge_json_schemas`), and stateful multi-observation accumulation (`SchemaAccumulator`) that tracks `required` intersections, widens `integer` + `number`, handles mixed/empty arrays, and ignores truncated or invalid JSON payloads.
- **What external functionality is required**: Shared Collector ingestion and OpenAPI synthesis must partition observations by `(service, endpoint, status_code, media_type)` and merge schemas incrementally rather than overwriting `EndpointRecord` schemas with the last request.
- **Expected public interface**: Collector `POST /v1/telemetry`, `GET /v1/topology`, `GET /v1/openapi.json`
- **Expected input and output**:
  - Input: Canonical `TelemetryEvent` records (`response_status`, `request_headers["content-type"]`, `response_headers["content-type"]`, `request_payload`, `response_payload`, `payload_truncated`).
  - Output: Deterministic, status-partitioned OpenAPI 3.1 schema fragments with optional fields preserved.
- **Why the dependency is needed**: `SchemaAccumulator` and `merge_json_schemas` are complete and tested inside `argus-python`, but the read-only Collector boundary currently replaces schemas on each event and does not partition response schemas by status code.
- **Blocks current functionality?**: No (Python schema intelligence works independently as a standalone module).
- **Python component works independently?**: Yes.
- **Suggested integration acceptance criteria**: Replaying two events with different optional fields or mixed `200`/`404` responses in either order yields identical OpenAPI 3.1 schemas, and `payload_truncated=True` events do not overwrite valid schemas.
- **Priority**: P1 (Important)
- **Current status**: `READY_FOR_INTEGRATION`

---

## DEP-02: Per-Producer Drop Accounting & Drop-Cause Breakdown at Shared Collector Ingestion

- **Dependency ID**: `DEP-02`
- **Name**: Multi-Producer Drop Aggregation and Export Failure Accounting
- **Python component affected**: `argus_python.buffer.TelemetryBuffer`, `argus_python.exporter.LoopbackExporter`, `argus_python.middleware.ArgusASGIMiddleware`
- **What Vansh's component already provides**: Distinct counters for buffer slot capacity drops (`capacity_drops_total`), buffer byte-budget drops (`byte_budget_drops_total`), combined buffer drops (`dropped_events_total`), and failed HTTP export events (`export_failed_events_total`) via `TelemetryBuffer` and `ExporterStats`.
- **What external functionality is required**: Shared ingestion protocol and Collector aggregation must support per-producer/per-worker instance identification so independent Python worker processes sum drops additively rather than taking `max(dropped_events_total)` across all producers, plus optional separation of buffer drops vs export delivery failures.
- **Expected public interface**: Shared `TelemetryBatchIn` wire contract and `POST /v1/telemetry` / `GET /v1/topology` endpoints.
- **Expected input and output**:
  - Input: Batch envelope (`service`, `runtime`, optional `producer_id`, `dropped_events_total`, optional `export_failed_events_total`).
  - Output: Accurate aggregated drop KPI across concurrent workers without double-counting retries or restarts.
- **Why the dependency is needed**: Multi-worker ASGI servers (e.g., `uvicorn --workers 4`) run separate Python processes with independent `TelemetryBuffer` counters; the current shared batch schema lacks a producer identity field and drop-cause distinction.
- **Blocks current functionality?**: No for single-process sensors; blocks multi-worker drop aggregation accuracy.
- **Python component works independently?**: Yes.
- **Suggested integration acceptance criteria**: Two independent Python workers reporting 3 and 5 buffer drops yield 8 total drops in Collector topology across overlapping batches and process restarts.
- **Priority**: P1 (Important)
- **Current status**: `BLOCKED_BY_EXTERNAL_DEPENDENCY`

---

## DEP-03: Privacy Capture-Mode Distinction in Shared Wire Metadata

- **Dependency ID**: `DEP-03`
- **Name**: Explicit Distinction Between Omitted/Minimized Payloads and Empty Payloads
- **Python component affected**: `argus_python.privacy.PrivacyPolicy` (`PrivacyPolicy.minimal()`), `argus_python.middleware.ArgusASGIMiddleware`
- **What Vansh's component already provides**: `PrivacyPolicy.minimal()` for metadata-only telemetry (allowlisted headers, `capture_request_body=False`, `capture_response_body=False`, non-reversible principal pseudonymization) and default sensitive header redaction (`[REDACTED]`).
- **What external functionality is required**: Shared wire specification and Collector Contract comparison to recognize when a Runtime Sensor intentionally omitted bodies (or skipped binary media types) rather than treating `b""` as an empty body or clean inspection.
- **Expected public interface**: Optional shared wire/batch metadata field in `TelemetryEvent` or `TelemetryBatchIn` and Collector Contract Drift evaluator.
- **Expected input and output**:
  - Input: Canonical 14-field `TelemetryEvent` plus shared capture-completeness metadata if adopted across runtimes.
  - Output: Collector marks schema/leak evidence as unassessed/incomplete when body capture is disabled by privacy policy or truncated.
- **Why the dependency is needed**: Under the current 14-field wire schema, an intentionally uncaptured body and a genuine 0-byte HTTP body both serialize as empty `""`, preventing downstream systems from separating clean checks from uncaptured telemetry.
- **Blocks current functionality?**: No (`PrivacyPolicy.minimal()` and `PrivacyPolicy.standard()` both operate cleanly inside Python).
- **Python component works independently?**: Yes.
- **Suggested integration acceptance criteria**: Sending events produced under `PrivacyPolicy.minimal()` does not trigger false empty-body Contract Drift or claim full payload leak clearance.
- **Priority**: P2 (Improvement)
- **Current status**: `BLOCKED_BY_EXTERNAL_DEPENDENCY`

---

## DEP-04: Downstream Consumption of Inspection Truncation & Suppression Metadata

- **Dependency ID**: `DEP-04`
- **Name**: Surfacing `InspectionReport` Completeness Flags in Shared Alerts
- **Python component affected**: `argus_python.scanners.PayloadInspector` (`InspectionReport`)
- **What Vansh's component already provides**: Backward-compatible `InspectionReport` with `inspection_truncated: bool` and `findings_suppressed: int` indicating when byte bounds (`max_inspect_bytes`) or finding limits (`max_findings`) truncated inspection.
- **What external functionality is required**: Shared Collector alert generation to surface truncation/suppression metadata alongside alert records.
- **Expected public interface**: `PayloadInspector.inspect(payload_bytes) -> InspectionReport`.
- **Expected input and output**:
  - Input: Raw payload bytes.
  - Output: Masked findings, schema, and completeness flags (`inspection_truncated`, `findings_suppressed`).
- **Why the dependency is needed**: Existing Collector prototype reads `findings` and `inferred_schema` only, ignoring `inspection_truncated` and `findings_suppressed`.
- **Blocks current functionality?**: No (`PayloadInspector` preserves full backward compatibility).
- **Python component works independently?**: Yes.
- **Suggested integration acceptance criteria**: Collector alerts or endpoint diagnostics reflect when payload inspection hit configured byte or finding caps.
- **Priority**: P2 (Improvement)
- **Current status**: `READY_FOR_INTEGRATION`
