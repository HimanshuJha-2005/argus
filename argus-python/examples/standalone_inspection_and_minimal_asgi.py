"""Standalone example: PrivacyPolicy.minimal(), SensorConfig, PayloadInspector, and SchemaAccumulator."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argus_python import (
    ArgusASGIMiddleware,
    InspectionPolicy,
    PayloadInspector,
    PrivacyPolicy,
    SchemaAccumulator,
    SensorConfig,
)


async def minimal_asgi_app(scope, receive, send):
    """Framework-neutral pure ASGI 3.0 application."""
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b'{"ok":true}'})


# Configure minimal metadata-only ASGI Runtime Sensor
sensor_config = SensorConfig(
    service_name="payments-python-service",
    enable_exporter=False,
    privacy=PrivacyPolicy.minimal(),
)
app = ArgusASGIMiddleware(minimal_asgi_app, config=sensor_config)


def run_standalone_inspection_demo() -> None:
    inspector = PayloadInspector(policy=InspectionPolicy(max_findings=20))
    synthetic_payload = json.dumps(
        {
            "customer_email": "demo-user@example.invalid",
            "api_token": "sk" + "_live_dummy_test_sample_token_998124",
            "order_total": 149.95,
        }
    ).encode("utf-8")

    report = inspector.inspect(synthetic_payload)
    print("Leaks detected:", report.has_leaks)
    for finding in report.findings:
        print(f"- [{finding.severity.value}] {finding.category.value}: {finding.description} ({finding.matched_sample})")

    accumulator = SchemaAccumulator()
    accumulator.observe(b'{"orderId":"ord_1","total":100}')
    accumulator.observe(b'{"orderId":"ord_2","total":100.5,"coupon":"SAVE10"}')
    print("Inferred merged schema:", json.dumps(accumulator.schema, indent=2))


if __name__ == "__main__":
    run_standalone_inspection_demo()
