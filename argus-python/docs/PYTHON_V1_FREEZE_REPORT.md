# Argus Python V1 Freeze Report

**Prepared for**: Vansh & Codex (Senior Engineering Review)  
**Scope**: `argus-python/` (`ArgusASGIMiddleware`, `TelemetryEvent`, `TelemetryBuffer`, `LoopbackExporter`, `PrivacyPolicy`, `SensorConfig`, `PayloadInspector`, `SchemaAccumulator`)  
**Ownership Boundary**: Strictly confined to `argus-python/`; zero edits to `argus-agent/`, `argus-core/`, `argus-sample/`, `argus-ui/`, `argus_python/collector.py`, or shared specs/docs.

---

## Final review

**Freeze Python V1 with performance limitations.** The figures below record the original Cycle 3 run. The final review reproduced 79 passing tests, then added three regression tests. All 82 passed on CPython 3.13.1 with one Starlette deprecation warning. The review also built a wheel with setuptools, installed it into a temporary target and verified all 28 public exports using existing runtime dependencies.

The Runtime Sensor now preserves single-use ASGI header iterables for applications and servers. Custom header names are case-insensitive and allowlists respect sensitive markers.

The original benchmark counted the shutdown request before recording its final Telemetry Event. Its snapshot covered 80,602 events. It could not establish the final queue state after the handler returned. The corrected benchmark excludes that control request. A 6.06-second repeat completed 942 workload requests plus 107 observed control and warmup calls. All 1,049 events reached the Collector with zero failures, drops, buffered events or remaining Argus tasks. The longer performance results predate these fixes.

## 1. Executive Summary

During this final optimization, verification, and V1 feature-freeze cycle, the Python Runtime Sensor and inspection subsystem was profiled end-to-end, optimized across its request path, exporter loop, and schema merger, stress-tested across a continuous 10+ minute (`610.07s`) dual-process workload (`80,477` requests, `0` failures, matching event counts at the measurement snapshot), and brought to `79/79` passing tests (`74` baseline + `5` new regression tests).

- **Raw request-path cost**: Reduced by **18.3%** (`standard`: `55.785 µs -> 45.569 µs`, `-35.0%` fewer function calls in `cProfile`) and **13.1%** (`minimal`: `44.354 µs -> 38.559 µs`).
- **Exporter batch efficiency**: Increasing default `flush_interval_seconds` from `0.05` (`50 ms`) to `0.10` (`100 ms`), skipping empty-buffer `flush_once()` coroutine calls, and avoiding unnecessary base64 work cut live Uvicorn HTTP POST batches by **48.7%–50.8%** (`470 -> 241` standard; `474 -> 233` minimal) and lowered separate Collector process CPU by **26.0%** (`3.8438s -> 2.8438s`).
- **Independent schema engine**: Direct object/array/primitive merge fast paths improved `merge_json_schemas()` by **70.1%** (`19.376 µs -> 5.785 µs`) and more than doubled `SchemaAccumulator.observe()` throughput (`20,428.5 -> 43,803.0 ops/sec`, **2.14x**).
- **Target honesty**: The in-process `< 0.3 ms` added p99 latency target is **MET**, while the `< 1%` server CPU overhead target on trivial FastAPI routes remains **NOT MET** (`+83.3%` standard / `+66.7%` minimal over Uvicorn) because background `httpx` HTTP/1.1 + JSON/base64 transport on the shared event loop adds `~0.6–0.8 ms CPU/req` beyond the `~0.045 ms` request path itself.

**Recommended Classification**: **B. V1 FREEZE WITH PERFORMANCE LIMITATIONS**

---

## 2. Final Component Inventory

| Module | Role | Classification | Key Capabilities & Final State |
| --- | --- | --- | --- |
| `argus_python/__init__.py` | Public API | `COMPLETE` | Exports 28 canonical symbols cleanly (`__all__`); `Requires: httpx` only |
| `argus_python/telemetry.py` | Wire schema & truncation | `COMPLETE` | 14-field canonical `TelemetryEvent`, 64 KB cap, empty-payload b64 skip, `_STANDARD_METHODS` fast path |
| `argus_python/privacy.py` | Header/body privacy | `COMPLETE` | `standard()` / `minimal()` / `drop_all`, C tuple `startswith`, single-pass `should_skip_body()` & `sanitize_request_with_auth()` |
| `argus_python/config.py` | Config & env parsing | `COMPLETE` | Loopback validation, power-of-two capacity, finite intervals, default `flush_interval_seconds=0.10` (`100 ms`) |
| `argus_python/middleware.py` | ASGI 3.0 Runtime Sensor | `COMPLETE` | Converters, `Mount`/nested routers, lifespan cleanup, `499` disconnects, single-chunk body fast path (`_append_payload_chunk`), failure isolation |
| `argus_python/buffer.py` | Bounded FIFO queue | `COMPLETE` | `16,384` slots & `64 MiB` byte cap, non-waiting `acquire(blocking=False)`, `itertools.count()` drop counters, `clear()` swap |
| `argus_python/exporter.py` | Background exporter & breaker | `COMPLETE` | Pooled loop-bound `httpx.AsyncClient(trust_env=False)`, `50`-fail/`60s` half-open breaker, safe encoding accounting, `0.10s` cadence + idle skip |
| `argus_python/scanners/` | PII, Secret & Entropy scanners | `COMPLETE` | `spans_overlap` deduplication, Luhn validation, reduced FPs, bounded `InspectionPolicy`, masked `InspectionReport` |
| `argus_python/schema.py` | Payload schema inference | `READY_FOR_INTEGRATION` | Depth/sampling-bounded iterative inference, fast-path object/array/primitive commutative merging, `SchemaAccumulator` |
| `argus_python/collector.py` | Shared Collector boundary | `EXTERNAL_BOUNDARY` | Read-only unmodified prototype used for integration & benchmark validation |

---

## 3. Baseline Performance (Before Final-Cycle Optimizations)

- **Test baseline**: `74 passed, 0 failed` (`python -m pytest -v`).
- **Component profiler baseline (`profile_components.py`)**: Raw ASGI call `0.617 µs` bare vs `55.785 µs` standard (`+55.169 µs`) and `44.354 µs` minimal (`+43.737 µs`); `cProfile` `686,001` calls / `0.343s` across `2,000` calls; `schema_merge` `19.376 µs`; `inspect_medium_600b` `200.036 µs`.
- **In-process baseline (`run_benchmarks.py`)**: `fastapi_sequential_1000` baseline `1.0761 ms` mean (`p99=1.5963 ms`, `928.6 RPS`), standard `1.1605 ms` (`p99=1.7078 ms`, `+0.1115 ms`), minimal `1.1476 ms` (`p99=1.6906 ms`, `+0.0943 ms`); `buffer_saturation_50000` `209,228.7 ops/s`; `schema_accumulator_observe` `0.0485 ms` (`20,428.5/s`).
- **Multi-process Uvicorn lightweight baseline (`5 × 500`, `c=20`, `50 ms` flush)**:
  - `baseline`: `p50=155.889 ms`, `p99=715.378 ms` (`stdev 49.370`), `91.5 RPS`, `1.2188 ms CPU/req`
  - `standard`: `p50=151.056 ms`, `p99=788.332 ms` (`stdev 86.141`), `94.0 RPS`, `2.1875 ms CPU/req` (`+79.5%`, `470` POST batches)
  - `minimal`: `p50=154.928 ms`, `p99=727.193 ms` (`stdev 124.432`), `94.7 RPS`, `1.9688 ms CPU/req` (`+61.5%`, `474` POST batches)
  - `Collector`: `55.63 MiB`, `3.8438s` CPU (`8,644` events ingested).

---

## 4. Profiling Results (`profile_components.py` + Uvicorn Attribution)

1. **Dominant Multi-Process Bottleneck (~94% of added server CPU)**: Asynchronous `httpx` HTTP/1.1 + JSON + base64 loopback export consumed `~0.75–0.97 ms CPU/req` on trivial handlers (compare `export_disabled` `0.8125–0.8750 ms/req` vs `standard` `1.7188–2.1875 ms/req`). At ~100 RPS, `50 ms` flush cadence produced ~`5.8` events/batch.
2. **Request-Path Bottlenecks (cProfile top contributors over 2,000 standard calls, total `~55 µs/req`)**:
   - `sanitize_headers` + `_extract_auth_context`: `~13 µs` total (`0.113s` cum across header decoding/filtering/auth passes).
   - `should_skip_body` + `is_binary_content_type` `<genexpr>` called twice per request: `~8–10 µs` (`0.078s` cum, `24,000` generator allocations).
   - `TelemetryEvent.create`: `8.1–8.4 µs` (including `uuid.uuid4()` `2.67 µs` + header normalization).
   - Unconditional double `bytearray()` allocation/copy per request even on empty/minimal/single-chunk bodies.
3. **Inspection / Schema Bottlenecks**: `merge_json_schemas()` unconditionally called `_flatten_variants()` + `json.dumps(..., sort_keys=True)` on every object merge (`19.376 µs`); `infer_schema_observation()` eagerly UTF-8 encoded ASCII strings (`117.4–133.6 µs`).

---

## 5. Optimizations Implemented

| Optimization | Target | Original | Final | Improvement | Trade-off / Safety |
| --- | --- | --- | --- | --- | --- |
| Flush cadence `50 ms -> 100 ms` + idle empty-buffer skip + `_JSON_HEADERS` | `exporter.py`, `config.py` | `470`/`474` HTTP batches; `3.8438s` Collector CPU | `241`/`233` HTTP batches; **`2.8438s` Collector CPU** | **-49% batches; -26.0% Collector CPU** | +50 ms worst-case idle export latency; `stop()` & `>= batch_size` backlog remain immediate |
| Tuple `.startswith()`, byte-length/exact-bytes skip in `should_skip_body()`, single-pass key-first `sanitize_request_with_auth()` | `privacy.py` | `55.785 µs` std raw ASGI; `0.078s` cProfile `should_skip_body` | **`45.569 µs` std raw ASGI; `0.038s` `should_skip_body`** | **-18.3% raw ASGI; -51.3% skip check; -35% calls** | Identical redaction, allowlist, and `x-principal-*` semantics (`test_config_and_privacy.py`) |
| Lazy single-chunk body capture (`_append_payload_chunk`) & empty-body `b64encode` skip | `middleware.py`, `telemetry.py` | Always allocated 2 `bytearray`s/req | Zero `bytearray` allocs on GET/minimal/single-chunk bodies | Lower GC/allocation pressure (`0` GC runs in 10k cycle) | Preserves independent req/resp 64 KB truncation (`test_asgi_middleware.py`) |
| Direct object/array/primitive merges, deferred `json.dumps` sort, ASCII size guard | `schema.py` | `merge=19.376 µs`; `SchemaAccumulator=20,428.5/s` | **`merge=5.785 µs`; `SchemaAccumulator=43,803.0/s`** | **-70.1% merge; +114% (`2.14x`) observe RPS** | Output bit-for-bit identical, mutation-isolated, UTF-8 byte boundary verified (`test_schema.py`) |

---

## 6. Before-and-After Benchmark Tables

### 6.1 Multi-Process Uvicorn Lightweight & CPU-Bound Suites (`5` Rounds Each)

| Scenario | Workload | Med p50 (ms) | Med p99 (ms) | Med RPS | Med CPU (ms/req) | CPU Delta vs Base | App RSS (MiB) | Export Rate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Baseline (Before) | Light (`2,500`, c=20) | 155.889 | 715.378 | 91.5 | 1.2188 | — | 56.05 | — |
| Standard (Before, 50 ms) | Light (`2,500`, c=20) | 151.056 | 788.332 | 94.0 | 2.1875 | +79.5% | 59.55 | 100.0% |
| Minimal (Before, 50 ms) | Light (`2,500`, c=20) | 154.928 | 727.193 | 94.7 | 1.9688 | +61.5% | 58.91 | 100.0% |
| Baseline (After) | Light (`2,500`, c=20) | 132.626 | 695.223 | 108.6 | 0.9375 | — | 55.91 | — |
| Standard (After, 100 ms) | Light (`2,500`, c=20) | 137.900 | 610.942 | 107.7 | 1.7188 | +83.3% | 60.89 | 100.0% |
| Minimal (After, 100 ms) | Light (`2,500`, c=20) | 134.646 | 656.579 | 108.7 | 1.5625 | +66.7% | 60.36 | 100.0% |
| Export Disabled (After) | Light (`2,500`, c=20) | 120.685 | 609.371 | 121.7 | 0.8125 | -13.3% | 61.69 | 0.0% |
| Collector Unavailable (After) | Light (`2,500`, c=20) | 135.072 | 643.197 | 110.0 | 1.1562 | +23.3% | 64.70 | 0.0% (`OPEN`) |
| Collector Outage -> Recovery | Light (`200` + `200`) | 130.210 -> 125.031 | 609.625 -> 569.447 | 114.3 -> 111.8 | 1.3281 -> 2.9688 | — | 59.27 -> 59.62 | `OPEN` -> `CLOSED` (`353` delivered) |
| Buffer Saturation | Light (`600`, c=30, 1 KB) | 191.433 | 1052.837 | 109.3 | 0.8854 | — | 59.08 | `179` enq / `473` drop / `0` HTTP err |
| Baseline (After) | CPU PBKDF2 (`1,500`, c=10) | 76.314 | 200.729 | 111.8 | 8.2292 | — | 54.93 | — |
| Standard (After, 100 ms) | CPU PBKDF2 (`1,500`, c=10) | 75.073 | 177.802 | 118.5 | 7.9167 | -3.8% (noise) | 59.75 | 100.0% |
| Minimal (After, 100 ms) | CPU PBKDF2 (`1,500`, c=10) | 73.536 | 199.035 | 119.6 | 8.0729 | -1.9% (noise) | 59.34 | 100.0% |
| Export Disabled (After) | CPU PBKDF2 (`1,500`, c=10) | 75.498 | 194.342 | 114.5 | 8.0208 | -2.5% (noise) | 58.68 | 0.0% |

### 6.2 In-Process & Buffer Microbenchmarks (`run_benchmarks.py`)

- **Sequential FastAPI (`1,000`)**: Baseline `p50=1.0532 ms / p99=2.0615 ms`; Standard `p50=1.1651 ms (+0.1119) / p99=1.9759 ms (-0.0856)`; Minimal `p50=1.1370 ms (+0.0838) / p99=1.8387 ms (-0.2228)`.
- **Buffer (`capacity=16,384`)**: Publish saturation `229,533.4 ops/s` (peak `1,000.59 KiB`); single-thread drain `5,517,850.2 ops/s`; 4-producer + 1-consumer contention `305,617.9 ops/s` (`7,207` published = `7,207` consumed, `32,793` dropped, peak `474.39 KiB`, retained after drain `26.84 KiB`, retained after `clear()` `18.61 KiB`).
- **Scanners & Schema**: `inspect_small_clean_json` `0.0394 ms`; `inspect_leaky_1kb_json` `0.1789 ms`; `inspect_64kb_payload` `4.9525 ms`; `SchemaAccumulator.observe()` `0.0225 ms` (`43,803.0 ops/s`, up from `0.0485 ms`).

---

## 7. Sustained 10-Minute Workload & Reliability Results (`run_sustained_workload.py`)

- **Execution**: `610.07s` sustained local FastAPI/Uvicorn load (`concurrency=8`, `10 ms` pacing) exporting live over loopback TCP to Uvicorn Collector, followed by `15.0s` idle cooldown and explicit `sensor.shutdown()`.
- **Requests**: `80,477` workload requests completed (`131.91 RPS`, **`0` request failures**), plus `126` warmup/control requests (`80,603` total observed). Latency: `mean=42.800 ms`, `p50=32.615 ms`, `p95=98.501 ms`, `p99=153.681 ms`; `p99_loop_lag_ms=9.635 ms`, `max_loop_lag_ms=20.467 ms`.
- **Memory**: App RSS `57.99 MiB` start -> `61.40 MiB` peak -> `59.62 MiB` end -> **`59.64 MiB` after cooldown (`+1.65 MiB` net, flat across all 20 timeline samples)**; Collector RSS `55.36 MiB` start -> `56.00 MiB` peak -> `55.98 MiB` after cooldown.
- **Pre-return snapshot**: `80,602` events produced = `80,602` enqueued = `80,602` exported = `80,602` Collector ingested (`enqueued_accounting_delta=0`, `exporter_vs_collector_delta=0`, `0` buffer drops, `0` export failures, `0` events remaining in buffer after shutdown, `argus_tasks_remaining_after_shutdown=[]`, `exporter_running_after_shutdown=False`).

---

## 8. Final Test Results

- **Total tests**: **79** (`74` prior + `5` new regression tests covering `should_skip_body()`, `sanitize_request_with_auth()`, default `flush_interval_seconds=0.10`, idle exporter skip, independent chunked request/response truncation at `max_payload_bytes`, and `merge_json_schemas()` fast paths / UTF-8 byte boundary).
- **Result**: **`79 passed, 0 failed, 0 skipped`** in final post-edit verification (`1.85s` + final re-run below).
- **Additional runtime verification**: `examples/standalone_inspection_and_minimal_asgi.py` exited `0`, emitting masked `SECRET_LEAK` and `PII_LEAK` findings and deterministic merged OpenAPI schema.

---

## 9. Privacy Verification

- Header redaction (`standard`) replaces credential headers and markers (`authorization`, `cookie`, `set-cookie`, `x-api-key`, `*token*`, `*secret*`, `*password*`) with `"[REDACTED]"` while decoding header keys before values on skipped/dropped entries.
- `PrivacyPolicy.minimal()` strips `x-principal-id` from `request_headers`, filters strictly to `SAFE_HEADER_ALLOWLIST`, omits all request/response bodies (`b""`), and SHA-256 pseudonymizes `principal_id` (`p:<12hex>`).
- Binary (`image/*`, `audio/*`, `video/*`, `multipart/form-data`, `application/octet-stream`, `application/pdf`, etc.) and compressed (`Content-Encoding` other than empty/`identity`) bodies are skipped in one pass before buffer allocation.
- Query strings never enter `path` or `route_template`; loopback enforcement rejects non-loopback collector URLs even if `allow_remote_collector=True`; `httpx.AsyncClient(trust_env=False)` blocks `HTTP_PROXY`/`HTTPS_PROXY` exfiltration.

---

## 10. Performance Target Evaluation

| Target | Context | Status | Evidence & Technical Cause |
| --- | --- | --- | --- |
| `< 0.3 ms` added p99 latency | In-process ASGI (`ASGITransport`) | **MET** | Standard `-0.0856 ms` p99 (`+0.1119 ms` p50); Minimal `-0.2228 ms` p99 (`+0.0838 ms` p50); raw ASGI call adds `~45 µs` / `~38 µs` |
| `< 0.3 ms` added p99 latency | Multi-process Uvicorn TCP (`c=20`) | **INCONCLUSIVE** | Baseline TCP loopback p99 jitter (`49–461 ms` stdev) masks sub-millisecond sensor cost |
| `< 1%` CPU overhead | Lightweight JSON endpoints (`~0.94–1.22 ms/req`) | **NOT MET** | Measured `+83.3%` standard / `+66.7%` minimal (`~0.63–0.78 ms CPU/req` extra) from HTTP/1.1 + JSON/base64 exporter work |
| `< 1%` CPU overhead | PBKDF2 CPU endpoint (`~8.2 ms/req`) | **NOT MET / BLOCKED BY SHARED ARCHITECTURE** | Analytical `~7–9%` export cost is masked inside `±0.6 ms/req` Windows CPU clock variance; achieving `< 1%` CPU on sub-10ms Python routes requires binary shared IPC/wire protocol changes outside `argus-python/` |

---

## 11. Remaining Limitations

1. **HTTP/JSON export CPU cost on trivial handlers** (`~0.6–0.8 ms CPU/req`).
2. **Non-lock-free mutex buffer** (`threading.Lock` with non-waiting `acquire(blocking=False)` on `offer()`).
3. **Standard mode forwards unredacted eligible bodies locally** (`PrivacyPolicy.minimal()` disables body capture).
4. **Offline environment coverage**: Python `3.11`/`3.12`/`3.13t` (re-check) and un-installed frameworks (`Litestar`, `Django Channels`, `Quart`) are unverified; `pip wheel` offline requires pre-installed `setuptools`.
5. **Windows asyncio test sandbox constraint**: Windows `ProactorEventLoop` loopback socketpair requires host execution outside the restricted sandbox.

---

## 12. Outstanding Himanshu Dependencies

No new shared dependencies were added; four existing integration points remain documented in [HIMANSHU_DEPENDENCIES.md](./HIMANSHU_DEPENDENCIES.md):
- `DEP-01`: Multi-observation status-partitioned OpenAPI consumption in Collector (`READY_FOR_INTEGRATION`).
- `DEP-02`: Multi-worker `producer_id` & drop-cause breakdown in `TelemetryBatchIn` (`BLOCKED_BY_EXTERNAL_DEPENDENCY`).
- `DEP-03`: Wire metadata distinguishing omitted/minimal bodies from empty `b""` (`BLOCKED_BY_EXTERNAL_DEPENDENCY`).
- `DEP-04`: Surfacing `InspectionReport.inspection_truncated` / `findings_suppressed` (`READY_FOR_INTEGRATION`).

---

## 13. Independent Components Awaiting Integration

- `argus_python.schema` (`infer_schema_observation`, `merge_json_schemas`, `SchemaAccumulator`): Fully tested (`43,803 ops/sec`), zero runtime dependencies outside stdlib, ready for Collector OpenAPI synthesis (`DEP-01`).
- `argus_python.scanners` (`PayloadInspector` truncation/suppression flags): Tested and active on local payloads; completeness flags await shared Consumer (`DEP-04`).

---

## 14. Exact Reproduction Commands (from the repository root)

```powershell
# 1. Verify active editable package path & 28 public exports
.\argus-python\.venv\Scripts\python.exe -c "import argus_python; print(argus_python.__file__, len(argus_python.__all__))"

# 2. Run full regression suite
.\argus-python\.venv\Scripts\python.exe -m pytest argus-python/tests -v

# 3. Run standalone inspection & schema example
.\argus-python\.venv\Scripts\python.exe argus-python/examples/standalone_inspection_and_minimal_asgi.py

# 4. Run component profiler & in-process benchmark suite
.\argus-python\.venv\Scripts\python.exe argus-python/benchmarks/profile_components.py
.\argus-python\.venv\Scripts\python.exe argus-python/benchmarks/run_benchmarks.py

# 5. Run 5-round multi-process Uvicorn benchmarks
.\argus-python\.venv\Scripts\python.exe argus-python/benchmarks/run_uvicorn_benchmark.py

# 6. Run sustained >=10-minute stability & accounting validation
.\argus-python\.venv\Scripts\python.exe argus-python/benchmarks/run_sustained_workload.py
```

---

## 15. Final Acceptance Checklist

- [x] All 74 previous tests pass (`74/74`).
- [x] All new regression tests pass (`+5`, total `79/79`).
- [x] Performance baseline reproduced.
- [x] Major CPU bottlenecks identified.
- [x] Justified optimizations implemented.
- [x] Before-and-after benchmarks completed (`lightweight` + `cpu` PBKDF2 + in-process + contention).
- [x] Sustained workload completed (`610.07s`, `80,477` reqs).
- [x] No unexplained event loss (`enqueued_accounting_delta == 0`, `exporter_vs_collector_delta == 0`).
- [x] No demonstrated unbounded memory growth (`57.99 -> 59.64 MiB` after cooldown).
- [x] No orphaned background tasks after shutdown (`[]` remaining).
- [x] Privacy guarantees preserved.
- [x] Collector compatibility preserved (`80,602` ingested live in sustained run; `collector.py` unmodified).
- [x] Canonical wire structure preserved (`14` canonical fields).
- [x] Wheel installation and public imports verified in final review.
- [x] Independent assets remain available (`schema.py`, `scanners/`).
- [x] Ownership boundaries verified (`git status --short` confirms edits restricted to `argus-python/`).
- [x] Remaining limitations documented honestly.

---

## 16. Recommended V1 Release Classification

**B. V1 FREEZE WITH PERFORMANCE LIMITATIONS**

Freeze the Python feature set for controlled evaluation. The lightweight workload missed the CPU target and the live p99 result remains inconclusive. Standard mode sends eligible raw bodies to the local Collector. Minimal mode omits bodies and retains literal Paths.
