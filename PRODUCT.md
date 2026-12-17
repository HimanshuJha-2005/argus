# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Backend engineers, tech leads, AppSec teams, startup CTOs, and technical investors evaluating runtime API security and contract governance for Java (Spring Boot) and Python (FastAPI) services.

## Product Purpose

Argus is a local-first, in-process runtime sentinel that attaches directly to running Java and Python microservices during testing, staging, and CI/CD. It passively maps living OpenAPI 3.1 contracts from real traffic, catches breaking contract drift and undocumented shadow endpoints before merge, and flags cleartext secret or PII leaks in sub-millisecond time without shipping raw customer payloads off-host.

## Positioning

Unlike static annotation generators (`springdoc-openapi`, Swagger) that miss untyped `Map` responses and undeclared runtime `500` exception envelopes, and unlike external eBPF or cloud WAF mirrors (`Akto`, `Levo`, `Salt`) that require cluster root access or off-host traffic ingestion to guess URL patterns, Argus executes directly inside the application runtime process. It observes exact framework route templates (`/api/v1/orders/{order_id}`) and decrypted post-TLS payloads over a bounded non-blocking memory buffer and local loopback Collector (`127.0.0.1:4319`).

## Operating Context

- The landing page (`/`) explains the runtime and shows screenshots from a local sample run. The quickstart (`/quickstart`) walks through Python or Java setup. The current site has no live Runtime Console route.
- Run locally during integration tests and staging via `-javaagent` (JVM) or ASGI middleware (Python FastAPI).

## Capabilities and Constraints

- Bounded lock-free / non-blocking ring buffers (`16,384` slots) that drop telemetry under saturation rather than blocking host request threads.
- 64 KB payload capture cap (`payload_truncated=True` flagged explicitly and excluded from schema merging).
- Deterministic regex + Shannon entropy + Luhn scanning (Stripe, AWS, GitHub PAT, JWT, PEM, DB URIs, PAN, Aadhaar, email, card) with non-reversible value masking (`sk_liv****8124`).
- Status- and media-type-partitioned OpenAPI 3.1 incremental schema merging.
- Strict loopback isolation (`127.0.0.1:4319`).

## Evidence on Hand

Verified local metrics (`argus-python/docs/PYTHON_BENCHMARKS.md`):
- Raw in-process ASGI request-path capture overhead: `~45 µs`.
- OpenAPI 3.1 incremental schema merge throughput: `43,803 ops/sec`.
- Sustained multi-process workload: `80,477` requests over 10m with `0` buffer drops and `0` request failures.
- Verification on 2026-12-18 passed all 124 backend tests, including 16 Java tests on JDK 22 and 108 Python tests on Python 3.13.1.
- No external production customer logos, paid contracts, or third-party testimonials exist yet; none may be fabricated.

## Product Principles

1. Show the actual mechanism (wire capture $\rightarrow$ masked finding $\rightarrow$ OpenAPI diff) before marketing prose.
2. Separate uninventable measured benchmarks cleanly from synthetic interactive product demonstrations.
3. Preserve strict local-first privacy posture without dark-pattern SaaS upsells or fake social proof.
