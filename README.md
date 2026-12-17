# Argus

**Local-first, in-process runtime security and living contract sentinel for Java and Python services during testing, staging, and CI/CD.**

[![Java 21](https://img.shields.io/badge/Java-21%20LTS-orange.svg?style=flat-square&logo=openjdk)](https://openjdk.org/)
[![Spring Boot 3](https://img.shields.io/badge/Spring%20Boot-3.4+-brightgreen.svg?style=flat-square&logo=springboot)](https://spring.io/)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg?style=flat-square&logo=python)](https://python.org/)
[![React + Vite](https://img.shields.io/badge/UI-React%20%2B%20TypeScript-61dafb.svg?style=flat-square&logo=react)](./argus-ui)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](./README.md)

---

## Overview

Argus attaches **inside** your application process (`-javaagent` on JVM / ASGI middleware on Python) instead of sitting outside as an eBPF sniffer or network proxy.

Running in-process lets Argus observe HTTP traffic **after** TLS termination with full framework context:

- **Exact Route Templates & Security Contexts:** Captures resolved framework templates (e.g., `/api/v1/orders/{orderId}`) and Spring `SecurityContextHolder` identity without guessing path variables from raw URLs.
- **Secret & PII Leak Detection:** Inspects bounded request/response payloads (64 KB cap) for Stripe keys, AWS keys, PEM private keys, JWTs, SSNs, and emails, surfacing masked alerts (`sk_liv...8124`) locally.
- **Living OpenAPI 3.1 & CI Gate:** Streams `TelemetryEvent` batches to a loopback Collector (`127.0.0.1:4319`) to synthesize runtime OpenAPI 3.1 contracts, flag Shadow Endpoints / Contract Drift, and fail CI builds via `scripts/argus_ci_gate.py`.

```mermaid
flowchart LR
    subgraph Sensors["In-Process Runtime Sensors (Non-Blocking Ring Buffers)"]
        JVM["argus-agent + argus-core\n(Java 21 ByteBuddy / DispatcherServlet)"]
        PY["argus-python\n(FastAPI / ASGI Middleware)"]
    end

    subgraph Collector["Local Loopback Collector (127.0.0.1:4319)"]
        Ingest["/v1/ingest & Secret/PII Alerts"]
        OpenAPI["Living OpenAPI 3.1 & Topology"]
    end

    subgraph Consumers["Verification & Visibility"]
        Gate["scripts/argus_ci_gate.py\n(Fails CI on Leaks, Shadow, Drift)"]
        UI["argus-ui\n(Topology, Alerts, Spec Inspector)"]
    end

    JVM -- "Loopback HTTP / Bounded 16,384-slot Ring Buffer" --> Ingest
    PY -- "Loopback HTTP / Bounded TelemetryBuffer" --> Ingest
    Ingest --> OpenAPI
    OpenAPI --> Gate
    OpenAPI --> UI
```

---

## Architectural Invariants

1. **In-Process Sensors ([ADR 0001](./docs/adr/0001-in-process-bytecode-instrumentation.md)):** Traffic is captured inside the JVM (`DispatcherServletAdvice`) or ASGI lifespan—never via external proxies or sidecar MITMs.
2. **Zero-Blocking Request Threads:** Telemetry offloading uses bounded, non-blocking buffers (`16,384` slots). Under saturation or Collector outages, events are dropped via atomic counters rather than stalling application threads.
3. **Local-First Privacy:** Raw payloads stay inside your local machine or CI runner (`127.0.0.1:4319`); leak findings store non-reversible masked samples only, and payloads exceeding `64 KB` are flagged `truncated` and excluded from schema merging.
4. **Zero Dependency Conflicts:** `argus-agent` shades its bytecode dependencies under `io.argus.agent.shadow.*` and bridges `jakarta.servlet` wrappers across Spring Boot's `LaunchedClassLoader`.

---

## Measured Benchmarks (Local Synthetic Workloads)

All performance claims in this repository come from reproducible local runs—not estimates:

- **Java Spring Boot 3.4.5 Fat-JAR (`argus-sample`, 200 warm-up + 2,000 requests via [run_java_benchmark.py](./scripts/run_java_benchmark.py)):**
  - Baseline: `19.433ms` p50 / `38.563ms` p99 (`44.3` RPS)
  - With `-javaagent:argus-agent.jar`: `19.632ms` p50 / `39.557ms` p99 (`45.2` RPS), `+0.199ms` p50 delta / `+0.994ms` p99 delta, `0` dropped events. See [docs/JAVA_BENCHMARKS.md](./docs/JAVA_BENCHMARKS.md).
- **Python FastAPI + Uvicorn Multi-Process Suite:**
  - `100.0%` Collector delivery (`2,711 / 2,711` events, `0` dropped) in standard/minimal modes and `0` HTTP errors under intentional buffer saturation (`600` concurrent requests on a `128`-slot buffer). See [argus-python/docs/PYTHON_BENCHMARKS.md](./argus-python/docs/PYTHON_BENCHMARKS.md).
- **Third-Party Runtime vs. Static Experiments:**
  - Verified against unmodified [`spring-petclinic-rest`](https://github.com/spring-petclinic/spring-petclinic-rest) (`v4.0.2`) and [`fastapi-realworld-backend`](https://github.com/borys25ol/fastapi-realworld-backend), catching undeclared `@ControllerAdvice` / `@app.exception_handler` error media types and custom `422`/`400`/`403`/`404` responses missed by static OpenAPI generation. See [docs/RUNTIME_VS_STATIC_EXPERIMENTS.md](./docs/RUNTIME_VS_STATIC_EXPERIMENTS.md).

---

## Quickstart

### 1. Build & Run All Tests

```bash
git clone https://github.com/HimanshuJha-2005/argus.git
cd argus

# Java engine + ByteBuddy agent + Spring Boot integration tests (15 tests)
mvn test package

# Python ASGI sensor + Collector + CI gate tests (99 tests)
.\argus-python\.venv\Scripts\python.exe -m pytest argus-python/tests

# Frontend TypeScript check & Vite bundle
cd argus-ui && npm install && npm run build
```

### 2. Launch Full Local Demo (Collector + FastAPI + UI)

```powershell
.\scripts\start-demo.ps1
```

This starts the Collector (`http://127.0.0.1:4319`), sample FastAPI service (`http://127.0.0.1:8000`), and Argus UI (`http://127.0.0.1:4000`).

### 3. Attach Java Runtime Sensor to a Spring Boot Fat-JAR

Start the Collector first, then boot the target fat-JAR with `-javaagent`:

```bash
.\argus-python\.venv\Scripts\python.exe -m uvicorn argus_python.collector:app --host 127.0.0.1 --port 4319

java -javaagent:argus-agent/target/argus-agent-0.1.0-SNAPSHOT.jar \
     -jar argus-sample/target/argus-sample-0.1.0-SNAPSHOT.jar
```

Exercise endpoints (use `curl.exe` in Windows PowerShell):

```bash
curl.exe http://127.0.0.1:8080/api/v1/orders/ord_998124
curl.exe http://127.0.0.1:8080/api/v1/internal/dump
curl.exe -X POST http://127.0.0.1:8080/api/v1/users/usr_456 \
     -H "Content-Type: application/json" \
     -d '{"name":"Alice","role":"LEAD"}'
```

### 4. Enforce the CI/CD Contract & Leak Gate

After running integration tests against an instrumented service:

```bash
python scripts/argus_ci_gate.py --contract path/to/openapi.json
```

Exits `1` if any Secret/PII leak alert, undocumented **Shadow Endpoint** (`--allow-shadow` to warn only), or **Contract Drift** (`--allow-drift` to warn only) is present in the Collector.

---

## Repository Structure

```text
argus/
├── GLOSSARY.md                # Canonical ubiquitous domain terminology
├── AGENTS.md                  # Alignment rules & invariants for contributors/agents
├── PRODUCT.md                 # Product positioning, constraints, and evidence
├── MASTERPLAN.md              # Roadmap & milestone strategy
├── argus-core/                # Java 21 lock-free ring buffer & PayloadInspector
├── argus-agent/               # ByteBuddy -javaagent for Spring DispatcherServlet + ClassLoader bridge
├── argus-sample/              # Spring Boot 3.4 verification fat-JAR & integration tests
├── argus-python/              # FastAPI/ASGI Runtime Sensor, PII/Secret scanners, & Collector (:4319)
├── argus-ui/                  # React + TypeScript landing page & live Runtime Console (/app)
├── scripts/
│   ├── argus_ci_gate.py       # CI/CD gate against /v1/topology and /v1/alerts
│   ├── run_java_benchmark.py  # Reproducible Spring Boot baseline vs -javaagent benchmark
│   └── start-demo.ps1         # Local Windows PowerShell demo launcher
└── docs/
    ├── JAVA_BENCHMARKS.md                # Measured Spring Boot fat-JAR latency & ingestion results
    ├── RUNTIME_VS_STATIC_EXPERIMENTS.md  # Third-party Java & FastAPI contract drift findings
    ├── adr/                              # Architecture Decision Records
    └── spec/                             # Java & Python TelemetryEvent wire specifications
```

---

## Founding Team

* **Himanshu Jha** ([@HimanshuJha-2005](https://github.com/HimanshuJha-2005)): Co-Founder & CTO (Systems Architecture, `argus-agent`, `argus-core`)
* **Vansh**: Co-Founder & Head of Product/Data (`argus-python`, PII Entropy Engine, `argus-ui`)
* **Koustav**: Co-Founder & Head of Growth (Documentation, Grants, Developer Relations)

---

## Contributing & Agent Guidelines

All contributors and AI coding assistants must adhere to [AGENTS.md](./AGENTS.md) and [GLOSSARY.md](./GLOSSARY.md). No pass-through boilerplate, no fake abstraction layers—deep modules only.
