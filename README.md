<div align="center">

# ARGUS

**Local-first, in-process runtime security and living OpenAPI 3.1 contracts for Java and Python.**

Attaches inside Spring Boot (`-javaagent`) and FastAPI (ASGI) during testing, staging, and CI/CD—catching secret leaks, Shadow Endpoints, and runtime Contract Drift without network proxies or off-host payload shipping.

<p>
  <a href="https://runargus.pages.dev">Website</a> &nbsp;·&nbsp;
  <a href="#why-runtime">Why Runtime</a> &nbsp;·&nbsp;
  <a href="#what-argus-catches">What It Catches</a> &nbsp;·&nbsp;
  <a href="#how-it-stays-safe-under-load">Load Safety</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="./docs/RUNTIME_VS_STATIC_EXPERIMENTS.md">OSS Experiments</a>
</p>

[![CI](https://github.com/HimanshuJha-2005/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/HimanshuJha-2005/argus/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/runargus?style=flat-square&color=blue)](https://pypi.org/project/runargus/)
![Java 21](https://img.shields.io/badge/Java-21%20LTS-orange?style=flat-square)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3%20%26%204-6DB33F?style=flat-square)
![FastAPI](https://img.shields.io/badge/FastAPI-ASGI%203.0-009688?style=flat-square)
![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)

</div>

---

## Why Runtime

Static generators (`springdoc-openapi`, Swagger, FastAPI schema builders) read annotations and signatures—not what your exception handlers, untyped `Map` / `dict` returns, or operational endpoints actually emit at runtime. External eBPF or WAF mirrors sit outside TLS and guess `/orders/{id}` patterns with regex.

Argus runs **inside the application process** after TLS termination:

| Capability | Static OpenAPI (`springdoc` / FastAPI) | External Proxy / eBPF | **Argus** |
| :--- | :--- | :--- | :--- |
| Exact framework **Route Templates** (`/api/owners/{ownerId}`) | Yes | Heuristic guessing | **Yes (Servlet / ASGI)** |
| Runtime `@ControllerAdvice`, Servlet `Filter` & custom `422`/`400`/`500` envelopes | Often missed | Yes (plaintext only) | **Yes (post-TLS)** |
| Live cleartext **Secret & PII leak** alerts (`sk_live`, AWS, JWT, PII) | No | Partial (needs MITM) | **Yes (masked local alerts)** |
| **100% local-first** (no payloads leave host / CI runner) | Local | Cluster / Cloud agent | **Yes (`127.0.0.1:4319`)** |

---

## What Argus Catches

<p align="center">
  <img src="./docs/assets/argus-cli-catch.png" alt="Argus CLI detecting an active secret leak on GET /api/v1/internal/dump and failing CI with exit code 1" width="880" />
</p>

Verified live against unmodified [`spring-petclinic-rest`](https://github.com/spring-petclinic/spring-petclinic-rest) (`v4.0.2`) and [`fastapi-realworld-backend`](https://github.com/borys25ol/fastapi-realworld-backend) compared against each app's own OpenAPI spec ([full experiment report](./docs/RUNTIME_VS_STATIC_EXPERIMENTS.md)):

```text
# 1. Spring Boot 4 / SpringDoc (/petclinic/v3/api-docs)
$ argus run --jar spring-petclinic-rest-4.0.2.jar --service petclinic
$ argus gate --service petclinic --contract petclinic_declared_openapi.json
[ARGUS CI GATE] FAILED:
  - 56 secret/PII leak alert(s) detected
  - 3 undocumented shadow endpoint(s) detected
  - 1 endpoint(s) with OpenAPI contract drift
  -   POST /api/owners: HTTP 400: undeclared media type 'application/problem+json'
```

```text
# 2. FastAPI 0.165 (/openapi.json with custom @app.exception_handler)
$ argus gate --service conduit-fastapi --contract realworld_openapi.json
[ARGUS CI GATE] FAILED:
  - 10 secret/PII leak alert(s) detected
  - 1 undocumented shadow endpoint(s) detected
  - 5 endpoint(s) with OpenAPI contract drift
  -   POST /api/users: undeclared HTTP status(es): 400
  -   POST /api/users/login: HTTP 422: undocumented property 'errors'; HTTP 422: undocumented property 'message'; HTTP 422: undocumented property 'status'; HTTP 422: undocumented property 'status_code'; HTTP 422: undocumented property 'type'
  -   GET /api/user: undeclared HTTP status(es): 403
  -   GET /api/articles/{slug}: undeclared HTTP status(es): 404
```

Static generators document what controllers *meant* to return. Argus verifies what `@ControllerAdvice`, Servlet `Filter`s, custom exception handlers, and endpoints *actually* emit—and masks leaked secrets/PII locally (`sk_liv...8124`, `eyJhbG...oSqo`).

### Current Scope & Known Boundaries

- **Java (`-javaagent`):** Covers Servlet/Spring MVC (`Filter.doFilter`, `HttpServlet.service`, `DispatcherServlet.doDispatch`, `AsyncListener` for `StreamingResponseBody`/`CompletableFuture`, URL query strings, and `x-www-form-urlencoded` forms). Non-Servlet reactive stacks (**Spring WebFlux / Reactor Netty**) are not instrumented yet.
- **Python (`ArgusASGIMiddleware`):** Covers ASGI 3.0 HTTP and WebSocket scopes (FastAPI, Starlette, raw ASGI with ID/UUID path normalization). Async batch HTTP export trades CPU on trivial micro-routes (`+67–83%` CPU in [Python benchmarks](./argus-python/docs/PYTHON_BENCHMARKS.md)).
- **Payload Capture:** Adaptive `256 KB` L1 / `2 MB` L2 bounds with binary and compressed bodies (`image/*`, `multipart/form-data`, `gzip`, `br`) bypassed on the request path by design.

---

## How It Stays Safe Under Load

```text
Request Thread ──▶ ByteBuddy / ASGI Hook ──▶ Bounded Buffer (16,384 slots) ──▶ Background Flusher ──▶ 127.0.0.1:4319
                        │                                                                                    │
                Never blocks caller.                                                         PayloadInspector + Schema Diff
                Full = atomic drop counter.                                                  L1 256 KB / L2 2 MB · Masked only
```

| Guarantee | Implementation | Measured Verification |
| :--- | :--- | :--- |
| **Zero-Blocking Request Path** | Bounded `16,384`-slot buffers drop on saturation | `p50` `14.879ms` $\rightarrow$ `14.366ms`, `p99` `31.030ms` $\rightarrow$ `30.026ms` on `argus-sample` fat-JAR ([Java benchmarks](./docs/JAVA_BENCHMARKS.md)) |
| **Crash-Free Classloading** | Shaded `net.bytebuddy` under `io.argus.agent.shadow.*`; Jackson excluded from agent JAR | Verified across Spring Boot 3.4 & Spring Boot 4 / Jackson 3 |
| **Resilient Telemetry Export** | Circuit-breaker + bounded queue; Collector outage never degrades app | `0` HTTP errors under `600`-req saturation ([Python benchmarks](./argus-python/docs/PYTHON_BENCHMARKS.md)) |
| **Strict Loopback Privacy** | Loopback-only ingestion, `256 KB` L1 / `2 MB` L2 cap, irreversible masking (`sk_liv...8124`) | Raw payloads discarded; truncated payloads excluded from schema merge |

---

## Architecture

```mermaid
flowchart LR
    subgraph App["Host Process (JVM / ASGI)"]
        JVM["argus-agent (-javaagent)\nByteBuddy + Ring Buffer"]
        PY["argus-python\nArgusASGIMiddleware"]
    end

    subgraph Local["Loopback Collector (127.0.0.1:4319)"]
        Ingest["/v1/telemetry\nPII/Secret Scanner + OpenAPI 3.1"]
    end

    subgraph Enforce["CI & CLI"]
        Gate["argus gate / argus_ci_gate.py\nExit 1 on Leaks / Shadow / Drift"]
        Status["argus status\nLive Endpoints & Latency"]
    end

    JVM -- "Bounded 16,384 slots" --> Ingest
    PY -- "Bounded async batch" --> Ingest
    Ingest --> Gate
    Ingest --> Status
```

<details>
<summary>Standalone <code>argus-ui</code> package</summary>

`argus-ui` contains the static React landing page and local `/quickstart` setup guide. It runs independently and never polls the `:4319` Collector.

</details>

---

## Quickstart

### 1. Install the Unified CLI

```bash
pip install runargus
```

### 2. Run Against Spring Boot or FastAPI

`argus run` starts the loopback Collector (`127.0.0.1:4319`) and attaches the Runtime Sensor in one step:

```bash
# Java 21 (Spring Boot 3 / 4 fat-JAR)
argus run --jar path/to/your-app.jar --service orders-java

# Python 3.11+ (FastAPI / ASGI 3.0)
argus run --asgi app.main:app --service orders-python --port 8000
```

Or wrap an ASGI app directly in Python:

```python
from argus_python import ArgusASGIMiddleware

app = ArgusASGIMiddleware(
    fastapi_app,
    service_name="my-fastapi-service",
    collector_url="http://127.0.0.1:4319/v1/telemetry",
)
```

### 3. Inspect & Enforce in CI/CD

```bash
argus status --service orders-python
argus gate --service orders-python --contract path/to/openapi.json --min-severity HIGH
```

<details>
<summary><strong>Build from Source & Run Full Test Suites (175 Tests)</strong></summary>

```bash
git clone https://github.com/HimanshuJha-2005/argus.git
cd argus

# Python CLI, ASGI Runtime Sensor, scanners & Collector (147 tests)
python -m venv .venv
source .venv/bin/activate   # PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e "./argus-python[dev]"
python -m pytest argus-python/tests

# Java engine, Byte Buddy Runtime Sensor & Spring Boot sample (28 tests)
mvn test package

# Landing page build & browser E2E suite
cd argus-ui && npm ci && npm run build && npm test
```

</details>

---

## Benchmarks

Every number below is measured locally via reproducible scripts—never estimated:

- **Java Spring Boot 3.4.5 (`argus-sample`, 200 warm-up + 2,000 requests):** No measurable overhead regression (`14.879ms` $\rightarrow$ `14.366ms` p50, `31.030ms` $\rightarrow$ `30.026ms` p99, within single-host loopback jitter), `0` dropped events. ([docs/JAVA_BENCHMARKS.md](./docs/JAVA_BENCHMARKS.md))
- **Python FastAPI + Uvicorn (multi-process loopback):** `100.0%` delivery (`2,711 / 2,711`, `0` dropped) on sustained `100ms`-batch runs, and `0` HTTP errors under intentional saturation (`600` concurrent requests on a `128`-slot buffer; `473` excess events dropped non-blockingly). ([argus-python/docs/PYTHON_BENCHMARKS.md](./argus-python/docs/PYTHON_BENCHMARKS.md))

---

## Repository Map

- [`argus-core/`](./argus-core) — Lock-free ring buffer & `PayloadInspector` (Java 21)
- [`argus-agent/`](./argus-agent) — Shaded ByteBuddy `-javaagent` & `LaunchedClassLoader` bridge
- [`argus-sample/`](./argus-sample) — Spring Boot verification fat-JAR & integration tests
- [`argus-python/`](./argus-python) — Unified `argus` CLI, ASGI sensor, secret/PII scanners, OpenAPI synthesizer & `:4319` Collector
- [`argus-ui/`](./argus-ui) — React Cobalt landing page, CLI verification examples, and local setup guide (`/quickstart`)
- [`scripts/`](./scripts) — CI gate (`argus_ci_gate.py`), benchmark runner, local demo script
- [`docs/`](./docs) — ADRs, wire specs, benchmarks, experiment reports, product & architecture notes (`MASTERPLAN.md`, `PRODUCT.md`)

---

**The Founding Team:** Himanshu Jha ([@HimanshuJha-2005](https://github.com/HimanshuJha-2005)), Vansh Mhatre and Koustav Naskar

Contributions must follow [AGENTS.md](./AGENTS.md) and [GLOSSARY.md](./GLOSSARY.md).
