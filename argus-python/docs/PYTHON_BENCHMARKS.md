# Argus Python Benchmarks

All measurements were produced locally using synthetic workloads with zero external network transmission:
1. **Component Profiler**: `benchmarks/profile_components.py` (`cProfile`, direct microbenchmarks on request-path primitives, exporter flushes, schema, and scanners)
2. **In-process ASGI & Component Suite**: `benchmarks/run_benchmarks.py` (`httpx.ASGITransport`, `httpx.MockTransport`, `TelemetryBuffer` contention & memory retention)
3. **Multi-process Live TCP Loopback Suite**: `benchmarks/run_uvicorn_benchmark.py` (separate Uvicorn app and Uvicorn Collector processes on `127.0.0.1`, 5 measured rounds per mode after warm-up)
4. **Sustained 10-Minute Stability Run**: `benchmarks/run_sustained_workload.py` (`610.07s` active load + `15.0s` cooldown + clean lifespan shutdown)

---

## 1. Environment & Versions

- **Python**: `3.13.1`
- **OS / Machine**: `Windows-11-10.0.26200-SP0` (`AMD64`, `12` logical CPUs)
- **Dependencies**: `fastapi 0.165.0`, `starlette 1.10.0`, `httpx 0.29.0`, `pydantic 2.14.4`, `uvicorn 0.55.0`
- **Package Import**: `argus_python.__file__` -> `argus-python/argus_python/__init__.py`

---

## 2. Multi-Process FastAPI + Uvicorn Comparison (5 Rounds per Mode)

### 2.1 Lightweight Workload (`200` warm-up + `5 × 500 = 2,500` requests, concurrency `20`)

Mix of `GET /api/v1/orders/{id}` and `POST /api/v1/users/{id}`.  
- **Before (Baseline Final-Cycle)**: `flush_interval_seconds=0.05` (`50 ms`), prior to request-path/header/schema optimizations.  
- **After (Optimized)**: `flush_interval_seconds=0.10` (`100 ms`), empty-buffer wakeup skip, single-pass `should_skip_body()` / `sanitize_request_with_auth()`, lazy single-chunk body capture, compact `TelemetryEvent` fast paths.

| Mode (Phase) | Med p50 (ms) | Med p95 (ms) | Med p99 (ms) | p99 Stdev (ms) | Med RPS | Med CPU (ms/req) | CPU Stdev (ms) | CPU Delta vs Base | App RSS (MiB) | p99 / Max Lag (ms) | Export Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (Before) | 155.889 | 526.760 | 715.378 | 49.370 | 91.5 | 1.2188 | 0.1387 | — | 56.05 | 13.401 / 15.529 | — |
| Standard (Before, 50 ms) | 151.056 | 524.343 | 788.332 | 86.141 | 94.0 | 2.1875 | 0.2390 | +79.5% | 59.55 | 12.373 / 16.069 | 100.0% (`470` batches) |
| Minimal (Before, 50 ms) | 154.928 | 488.661 | 727.193 | 124.432 | 94.7 | 1.9688 | 0.2542 | +61.5% | 58.91 | 13.169 / 15.417 | 100.0% (`474` batches) |
| **Baseline (After)** | **132.626** | **442.411** | **695.223** | 460.911 | **108.6** | **0.9375** | 0.2906 | — | 55.91 | 12.139 / 32.501 | — |
| **Standard (After, 100 ms)** | **137.900** | **449.835** | **610.942** | 62.297 | **107.7** | **1.7188** | 0.2590 | **+83.3%** | 60.89 | 12.716 / 15.675 | 100.0% (`241` batches) |
| **Minimal (After, 100 ms)** | **134.646** | **460.331** | **656.579** | 51.739 | **108.7** | **1.5625** | 0.2092 | **+66.7%** | 60.36 | 12.332 / 16.081 | 100.0% (`233` batches) |
| Export Disabled (After) | 120.685 | 394.443 | 609.371 | 46.551 | 121.7 | 0.8125 | 0.1148 | -13.3% (noise) | 61.69 | 12.237 / 15.887 | 0.0% (`2,711` queued) |
| Collector Unavailable (After) | 135.072 | 458.339 | 643.197 | 37.010 | 110.0 | 1.1562 | 0.2303 | +23.3% | 64.70 | 13.153 / 15.417 | 0.0% (`OPEN`, `2,670` queued) |

- **Collector Process Across All 9 Repeated Runs**: CPU dropped **`3.8438s -> 2.8438s` (`-26.0%`)**, batch count dropped **`470 -> 241` (`-48.7%`)** for standard and **`474 -> 233` (`-50.8%`)** for minimal, both achieving `100.0%` delivery (`2,711 / 2,711` timed + warmup events; `8,644` total ingested, `0` dropped).

### 2.2 CPU-Consuming Workload (`100` warm-up + `5 × 300 = 1,500` requests, concurrency `10`)

Calibrated handler `POST /api/v1/compute/{item_id}` performs `hashlib.pbkdf2_hmac("sha256", ..., 10000)` (~`5.1 ms` deterministic C CPU per call):

| Mode | Med p50 (ms) | Med p95 (ms) | Med p99 (ms) | p99 Stdev (ms) | Med RPS | Med CPU (ms/req) | CPU Stdev (ms) | Added p99 (ms) | App RSS (MiB) | Med p99 Lag (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 76.314 | 158.500 | 200.729 | 20.128 | 111.8 | 8.2292 | 0.6022 | — | 54.93 | 65.921 |
| Standard (100 ms) | 75.073 | 137.401 | 177.802 | 26.491 | 118.5 | 7.9167 | 0.4822 | -22.927 | 59.75 | 82.707 |
| Minimal (100 ms) | 73.536 | 144.680 | 199.035 | 23.147 | 119.6 | 8.0729 | 0.6594 | -1.694 | 59.34 | 80.737 |
| Export Disabled | 75.498 | 146.967 | 194.342 | 26.993 | 114.5 | 8.0208 | 0.4398 | -6.387 | 58.68 | 79.219 |

*Note*: With `~8.0 ms/req` business logic CPU, Windows scheduler + `GetProcessTimes` `15.625 ms` quantum variance (`stdev ~0.48–0.66 ms/req`) obscures the fixed `~0.6–0.8 ms/req` exporter cost. Both `standard` and `minimal` exported `1,611 / 1,611` events (`100.0%`) in `77` and `80` batches respectively.

### 2.3 Collector Outage, Recovery & Buffer Saturation (Multi-Process Uvicorn)

| Scenario | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | RPS | CPU (ms/req) | App RSS (MiB) | p99 / Max Lag (ms) | Outcome |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Collector Outage (`200` reqs, c=20) | 164.189 | 130.210 | 420.832 | 609.625 | 114.3 | 1.3281 | 59.27 | 13.868 / 14.193 | `circuit_state=OPEN`, `161` retained |
| Collector Recovery (`200` reqs after restart + cooldown) | 167.070 | 125.031 | 378.109 | 569.447 | 111.8 | 2.9688 | 59.62 | 12.599 / — | `circuit_state=CLOSED`, `353` exported, `51` failed (probe), `0` buffered, `353` Collector ingested |
| Buffer Saturation (`600` reqs, c=30, 1 KB, cap=128, 32 KiB) | 261.687 | 191.433 | 751.501 | 1052.837 | 109.3 | 0.8854 | 59.08 | 12.484 / 13.622 | `653` observed, `179` enqueued, `473` dropped, `0` HTTP errors |

---

## 3. Component Profiling & Microbenchmark Results (`profile_components.py` & `run_benchmarks.py`)

### 3.1 Request-Path, Serialization & Schema Profiler Comparison (`profile_components.py`)

| Operation | Before (µs) | After (µs) | Improvement |
| --- | ---: | ---: | ---: |
| Raw ASGI call (`standard` sensor) | 55.785 | **45.569** | **-18.3%** |
| Raw ASGI call (`minimal` sensor) | 44.354 | **38.559** | **-13.1%** |
| `cProfile` 2,000 standard ASGI calls (calls / time) | 686,001 / 0.343s | **446,001 / 0.266s** | **-35.0% calls / -22.4% time** |
| `sanitize_headers` (standard / minimal) | 8.060 / 6.971 | **5.521 / 5.005** | **-31.5% / -28.2%** |
| `should_skip_body` (4,000 calls cumulative in cProfile) | — (prev `0.078s` total) | **0.038s** | **-51.3%** |
| `schema_merge` (`merge_json_schemas`) | 19.376 | **5.785** | **-70.1%** (`3.35x` faster) |
| `inspect_medium_600b` (`PayloadInspector`) | 200.036 | **165.719** | **-17.2%** |
| Gen0/Gen1/Gen2 GC triggers across 10k export cycle | `[0, 0, 0]` | `[0, 0, 0]` | Zero GC collections triggered |

### 3.2 In-Process Suite & Buffer Contention (`run_benchmarks.py`, Standalone Run)

| Workload | Before | After | Notes |
| --- | --- | --- | --- |
| Baseline FastAPI (`1,000` seq, `ASGITransport`) | mean `1.0761 ms`, p99 `1.5963 ms`, `928.6 RPS` | mean `1.1299 ms`, p50 `1.0532 ms`, p99 `2.0615 ms`, `884.5 RPS` | Uninstrumented |
| Instrumented Standard (`1,000` seq) | mean `1.1605 ms`, p99 `1.7078 ms` (`+0.1115`) | mean `1.2355 ms`, p50 `1.1651 ms` (`+0.1119`), p99 `1.9759 ms` (`-0.0856`) | Added p99 well `< 0.3 ms` |
| Instrumented Minimal (`1,000` seq) | mean `1.1476 ms`, p99 `1.6906 ms` (`+0.0943`) | mean `1.1823 ms`, p50 `1.1370 ms` (`+0.0838`), p99 `1.8387 ms` (`-0.2228`) | Added p99 well `< 0.3 ms` |
| Instrumented Concurrent (`500`, c=25) | mean `1.1797 ms` vs `1.0508 ms` | mean `1.3728 ms` (`p50 1.1482`) vs `1.0483 ms` (`p50 1.0301`) | `718.6 RPS` vs `940.9 RPS` |
| Collector Offline (`500`, `MockTransport`) | mean `1.1449 ms`, p99 `1.6748 ms`, `250` buffered | mean `1.1543 ms`, p99 `1.6863 ms`, `250` buffered | `circuit_state=OPEN` |
| Buffer Saturation (`50,000` offers, cap=16,384) | `209,228.7 ops/s`, peak `1,000.63 KiB` | **`229,533.4 ops/s`**, `217.833 ms`, peak `1,000.59 KiB` | `16,384` published, `33,616` dropped |
| Buffer Drain (`10,000` events, 100/batch) | — | **`5,517,850.2 ops/s`** | Reference-counted deque drain |
| Buffer Contention (4 producer threads × 10k + consumer) | — | **`305,617.9 ops/s`** (`130.882 ms`), peak `474.39 KiB` | `7,207` published = `7,207` consumed, `32,793` dropped; retained after drain `26.84 KiB`, after `clear()` `18.61 KiB` |
| Export Overhead (`5,000` events, 50 × 100) | mean `0.6194 ms`, p99 `0.9398 ms` | mean `0.6165 ms`, p99 `0.8873 ms` (`1,617.9 batches/s`) | Pooled `httpx.AsyncClient` |
| Inspect Small Clean JSON (n=1,000) | mean `0.0397 ms` (`24,974.0/s`) | mean `0.0394 ms` (`25,160.5/s`, peak `2.77 KiB`) | Bounded inspection |
| Inspect Leaky 1 KB JSON (n=500) | mean `0.1751 ms` (`5,700.0/s`) | mean `0.1789 ms` (`5,580.0/s`, peak `6.38 KiB`) | Bounded inspection |
| Inspect 64 KB Payload (n=100) | mean `5.3875 ms` (`185.6/s`) | **mean `4.9525 ms` (`201.9/s`, peak `709.70 KiB`)** | `-8.1%` latency |
| `SchemaAccumulator.observe()` (n=1,000) | mean `0.0485 ms` (`20,428.5/s`) | **mean `0.0225 ms` (`43,803.0/s`)** | **`2.14x` faster (`-53.6%`)** |

---

## 4. Sustained 10-Minute Multi-Process Stability (`run_sustained_workload.py`)

- **Duration**: `610.07s` active workload (`concurrency=8`, `10 ms` pacing) + `15.0s` cooldown + clean lifespan shutdown.
- **Traffic & Latency**: `80,477` workload requests completed (`131.91 RPS`, `0` failures), `126` control/warm-up requests (`80,603` total observed); mean `42.800 ms`, p50 `32.615 ms`, p95 `98.501 ms`, p99 `153.681 ms`; `p99_loop_lag_ms=9.635 ms`, `max_loop_lag_ms=20.467 ms`.
- **Memory Trajectory**: App RSS start `57.99 MiB` -> peak `61.40 MiB` -> end `59.62 MiB` -> after cooldown `59.64 MiB` (`+1.65 MiB` net); Collector RSS start `55.36 MiB` -> peak `56.00 MiB` -> end/cooldown `55.98 MiB`.
- **Exact Telemetry Reconciliation**: `80,602` produced = `80,602` enqueued = `80,602` exported = `80,602` Collector ingested (`enqueued_accounting_delta=0`, `exporter_vs_collector_delta=0`, `0` buffer drops, `0` export failures, `0` remaining in buffer after shutdown, `argus_tasks_remaining_after_shutdown=[]`).

---

## 5. Honest Performance Target Evaluation

1. **`< 0.3 ms` added p99 latency**:
   - **In-process ASGI (`ASGITransport`)**: **MET** (standard `-0.0856 ms` p99 / `+0.1119 ms` p50; minimal `-0.2228 ms` p99 / `+0.0838 ms` p50; raw ASGI call overhead `44.95 µs` standard / `37.94 µs` minimal).
   - **Multi-process Uvicorn over loopback TCP**: **INCONCLUSIVE** (`baseline p99 stdev = 460.9 ms` / `49.4 ms` under `c=20` masks the `~0.045 ms` request-path delta).
2. **`< 1%` CPU overhead**:
   - **Lightweight FastAPI routes**: **NOT MET** (`+83.3%` standard / `+66.7%` minimal over `0.9375 ms/req` baseline). Request-path capture itself adds only `~45 µs`, whereas async `httpx` HTTP/1.1 + JSON/base64 export accounts for `~0.6–0.8 ms/req` of server CPU.
   - **PBKDF2 CPU-consuming route (`~8 ms/req`)**: **NOT MET** (analytically `~7–9%` amortized export cost at `8 ms/req`, though inside single-host `±0.6 ms/req` CPU variance; achieving literal `< 1%` CPU overhead on fast Python routes is **BLOCKED BY SHARED ARCHITECTURE** unless non-HTTP binary IPC or substantially coarser export cadences replace 100 ms JSON/base64 POSTs).
