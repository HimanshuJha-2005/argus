<div align="center">

# ARGUS

**Local-first, in-process runtime security and living OpenAPI 3.1 contracts for Java and Python.**

Attaches inside Spring Boot (`-javaagent`) and FastAPI (ASGI) during testing, staging, and CI/CD—catching secret leaks, Shadow Endpoints, and runtime Contract Drift without network proxies or off-host payload shipping.

<p>
  <a href="#why-runtime">Why Runtime</a> &nbsp;·&nbsp;
  <a href="#what-argus-catches">What It Catches</a> &nbsp;·&nbsp;
  <a href="#how-it-stays-safe-under-load">Load Safety</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="./docs/RUNTIME_VS_STATIC_EXPERIMENTS.md">OSS Experiments</a>
</p>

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
| Exact framework **Route Templates** (`/api/owners/{ownerId}`) | Yes | Heuristic guessing | **Yes (`DispatcherServlet` / ASGI)** |
| Runtime `@ControllerAdvice` & custom `422`/`400`/`500` envelopes | Often missed | Yes (plaintext only) | **Yes (post-TLS)** |
| Live cleartext **Secret & PII leak** alerts (`sk_live`, AWS, JWT, PII) | No | Partial (needs MITM) | **Yes (masked local alerts)** |
| **100% local-first** (no payloads leave host / CI runner) | Local | Cluster / Cloud agent | **Yes (`127.0.0.1:4319`)** |

---

## What Argus Catches

Verified live against unmodified [`spring-petclinic-rest`](https://github.com/spring-petclinic/spring-petclinic-rest) (`v4.0.2`) and [`fastapi-realworld-backend`](https://github.com/borys25ol/fastapi-realworld-backend) compared against each app's own OpenAPI spec ([full experiment report](./docs/RUNTIME_VS_STATIC_EXPERIMENTS.md)):

```text
# 1. Spring Boot 4 / SpringDoc (/petclinic/v3/api-docs)
$ java -javaagent:argus-agent.jar -jar spring-petclinic-rest-4.0.2.jar
[Argus] Runtime sensor initialized with capacity 16384

$ python scripts/argus_ci_gate.py --contract petclinic_declared_openapi.json
[ARGUS CI GATE] FAILED:
  - 56 secret/PII leak alert(s) detected
  - 3 undocumented shadow endpoint(s) detected
  - 1 endpoint(s) with OpenAPI contract drift
  -   POST /api/owners: HTTP 400: undeclared media type 'application/problem+json'
```

```text
# 2. FastAPI 0.165 (/openapi.json with custom @app.exception_handler)
$ python scripts/argus_ci_gate.py --contract realworld_openapi.json
[ARGUS CI GATE] FAILED:
  - 10 secret/PII leak alert(s) detected
  - 1 undocumented shadow endpoint(s) detected
  - 5 endpoint(s) with OpenAPI contract drift
  -   POST /api/users: undeclared HTTP status(es): 400
  -   POST /api/users/login: HTTP 422: undocumented property 'errors'; HTTP 422: undocumented property 'message'; HTTP 422: undocumented property 'status'; HTTP 422: undocumented property 'status_code'; HTTP 422: undocumented property 'type'
  -   GET /api/user: undeclared HTTP status(es): 403
  -   GET /api/articles/{slug}: undeclared HTTP status(es): 404
```

Static generators document what controllers *meant* to return. Argus verifies what `@ControllerAdvice`, custom exception handlers, and filters *actually* emit—and masks leaked secrets/PII locally (`sk_liv...8124`, `eyJhbG...oSqo`).

---

## How It Stays Safe Under Load

```text
Request Thread ──▶ ByteBuddy / ASGI Hook ──▶ Bounded Buffer (16,384 slots) ──▶ Background Flusher ──▶ 127.0.0.1:4319
                        │                                                                                    │
                Never blocks caller.                                                         PayloadInspector + Schema Diff
                Full = atomic drop counter.                                                  64 KB cap · Masked samples only
```

| Guarantee | Implementation | Measured Verification |
| :--- | :--- | :--- |
| **Zero-Blocking Request Path** | Lock-free / bounded `16,384`-slot buffers drop on saturation | `+0.199ms` p50, `+0.994ms` p99 on `argus-sample` fat-JAR ([Java benchmarks](./docs/JAVA_BENCHMARKS.md)) |
| **Crash-Free Classloading** | Shaded `net.bytebuddy` & `com.fasterxml.jackson` under `io.argus.agent.shadow.*` | Verified across Spring Boot 3.4 & Spring Boot 4 / Jackson 3 |
| **Resilient Telemetry Export** | Circuit-breaker + bounded queue; Collector outage never degrades app | `0` HTTP errors under `600`-req saturation ([Python benchmarks](./argus-python/docs/PYTHON_BENCHMARKS.md)) |
| **Strict Loopback Privacy** | Loopback-only ingestion, `64 KB` cap, irreversible masking (`sk_liv...8124`) | Raw payloads discarded; truncated payloads excluded from schema merge |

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

    subgraph Enforce["CI & Inspection"]
        Gate["scripts/argus_ci_gate.py\nExit 1 on Leaks / Shadow / Drift"]
        UI["argus-ui\nTopology, Alerts & Spec Diff"]
    end

    JVM -- "Bounded 16,384 slots" --> Ingest
    PY -- "Bounded async batch" --> Ingest
    Ingest --> Gate
    Ingest --> UI
```

---

## Quickstart

### 1. Attach to a Spring Boot Fat-JAR

Start the loopback Collector, then launch any Spring Boot 3/4 JAR with `-javaagent`:

```bash
.\argus-python\.venv\Scripts\python.exe -m uvicorn argus_python.collector:app --host 127.0.0.1 --port 4319

java -javaagent:argus-agent/target/argus-agent-0.1.0-SNAPSHOT.jar \
     -jar your-spring-boot-app.jar
```

### 2. Wrap a FastAPI / ASGI App

```python
from argus_python import ArgusASGIMiddleware

app = ArgusASGIMiddleware(
    fastapi_app,
    service_name="my-fastapi-service",
    collector_url="http://127.0.0.1:4319/v1/telemetry",
)
```

### 3. Enforce in CI/CD

```bash
python scripts/argus_ci_gate.py --contract path/to/openapi.json
```

<details>
<summary><strong>Build & Run Full Test Suites + Local Demo</strong></summary>

```bash
git clone https://github.com/HimanshuJha-2005/argus.git
cd argus

# Java engine, Byte Buddy Runtime Sensor & Spring Boot sample (19 tests)
mvn test package

# Python ASGI Runtime Sensor, scanners, Collector & CI gate (114 tests)
.\argus-python\.venv\Scripts\python.exe -m pytest argus-python/tests

# Frontend TypeScript check & Vite build
cd argus-ui && npm install && npm run build

# Launch Collector (:4319) + sample FastAPI (:8000) + UI (:4000)
.\scripts\start-demo.ps1
```

</details>

---

## Benchmarks

Every number below is measured locally via reproducible scripts—never estimated:

- **Java Spring Boot 3.4.5 (`argus-sample`, 200 warm-up + 2,000 requests):** `+0.199ms` p50 delta (`19.433ms` $\rightarrow$ `19.632ms`), `+0.994ms` p99 delta (`38.563ms` $\rightarrow$ `39.557ms`), `0` dropped events. ([docs/JAVA_BENCHMARKS.md](./docs/JAVA_BENCHMARKS.md))
- **Python FastAPI + Uvicorn (multi-process loopback):** `100.0%` delivery (`2,711 / 2,711`, `0` dropped) and `0` HTTP errors under intentional saturation (`600` concurrent requests on a `128`-slot buffer). ([argus-python/docs/PYTHON_BENCHMARKS.md](./argus-python/docs/PYTHON_BENCHMARKS.md))

---

## Repository Map

- [`argus-core/`](./argus-core) — Lock-free ring buffer & `PayloadInspector` (Java 21)
- [`argus-agent/`](./argus-agent) — Shaded ByteBuddy `-javaagent` & `LaunchedClassLoader` bridge
- [`argus-sample/`](./argus-sample) — Spring Boot verification fat-JAR & integration tests
- [`argus-python/`](./argus-python) — ASGI sensor, secret/PII scanners, OpenAPI synthesizer & `:4319` Collector
- [`argus-ui/`](./argus-ui) — React landing page, sample Runtime Console screenshots and local setup guide (`/quickstart`)
- [`scripts/`](./scripts) — CI gate (`argus_ci_gate.py`), benchmark runner, demo launcher
- [`docs/`](./docs) — ADRs, wire specs, benchmarks, third-party experiment findings

---

## Founding Team

- **Himanshu Jha** ([@HimanshuJha-2005](https://github.com/HimanshuJha-2005)) — Co-Founder & CTO (`argus-agent`, `argus-core`)
- **Vansh** — Co-Founder & Head of Product/Data (`argus-python`, PII Entropy Engine, `argus-ui`)
- **Koustav** — Co-Founder & Head of Growth (Documentation, Grants, DevRel)

Contributions must follow [AGENTS.md](./AGENTS.md) and [GLOSSARY.md](./GLOSSARY.md).
