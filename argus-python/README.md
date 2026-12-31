# argus-python

Local-first in-process ASGI 3.0 **Runtime Sensor**, PII/secret entropy scanners, and deterministic JSON **Payload Schema** inference for Python microservices.

## Installation

```bash
# Unified CLI + local Collector + bundled Java Runtime Sensor
pip install runargus

# From a local source checkout
pip install -e "./argus-python[dev]"
```

Requires **Python 3.11+**.

## Quickstart (FastAPI / Starlette / ASGI 3.0)

```python
from fastapi import FastAPI
from argus_python import ArgusASGIMiddleware, PrivacyPolicy, SensorConfig

app = FastAPI()
app.add_middleware(
    ArgusASGIMiddleware,
    config=SensorConfig(
        service_name="orders-python-service",
        privacy=PrivacyPolicy.standard(),  # or PrivacyPolicy.minimal()
    ),
)
```

Environment configuration is also supported via `SensorConfig.from_env()`:
- `ARGUS_SERVICE_NAME`
- `ARGUS_COLLECTOR_URL` (must target loopback: `127.0.0.1`, `localhost`, `::1`)
- `ARGUS_UDS_PATH`
- `ARGUS_BUFFER_CAPACITY` (positive power of two, default `16384`)
- `ARGUS_MAX_BUFFER_BYTES` (default `67108864` / 64 MiB, or `none`)
- `ARGUS_L1_PAYLOAD_BYTES` (default `262144` / 256 KiB under pressure)
- `ARGUS_MAX_PAYLOAD_BYTES` (default `2097152` / 2 MiB L2 ceiling)
- `ARGUS_BATCH_SIZE` (default `100`)
- `ARGUS_FLUSH_INTERVAL_MS` (default `100`)
- `ARGUS_REQUEST_TIMEOUT_SECONDS` (default `5.0`)
- `ARGUS_FAILURE_THRESHOLD` (default `50`)
- `ARGUS_COOLDOWN_SECONDS` (default `60.0`)
- `ARGUS_ENABLE_EXPORTER` (`true` / `false`)
- `ARGUS_COLLECTOR_TOKEN` (Bearer token for local Collector auth)
- `ARGUS_EXCLUDE_PATHS` (comma-separated exact path exclusions)
- `ARGUS_PRIVACY_MODE` (`standard` / `minimal`)

## Standalone Payload Inspection & Schema Inference

See [examples/sample_fastapi.py](./examples/sample_fastapi.py) and [examples/standalone_inspection_and_minimal_asgi.py](./examples/standalone_inspection_and_minimal_asgi.py).

## Running Tests & Benchmarks

```bash
cd argus-python
python -m pytest -v
python benchmarks/run_benchmarks.py
python benchmarks/run_uvicorn_benchmark.py
```
