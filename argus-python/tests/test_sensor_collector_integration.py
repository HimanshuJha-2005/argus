import asyncio

import httpx
import pytest
from fastapi import FastAPI

from argus_python import (
    ArgusASGIMiddleware,
    LoopbackExporter,
    PrivacyPolicy,
    SensorConfig,
    TelemetryBuffer,
)
from argus_python.collector import CollectorState, create_collector_app


@pytest.mark.asyncio
async def test_sensor_to_exporter_to_collector_end_to_end_and_concurrency():
    collector_state = CollectorState()
    collector_app = create_collector_app(collector_state)
    collector_transport = httpx.ASGITransport(app=collector_app)

    buf = TelemetryBuffer(capacity=128)
    exporter = LoopbackExporter(
        buf,
        service_name="orders-python-service",
        batch_size=10,
        flush_interval_seconds=0.01,
        transport=collector_transport,
    )

    service_app = FastAPI()

    @service_app.get("/api/v1/orders/{order_id}")
    async def get_order(order_id: str):
        return {"orderId": order_id, "status": "CONFIRMED"}

    @service_app.post("/api/v1/users/{user_id}", status_code=201)
    async def create_user(user_id: str, payload: dict):
        return {"userId": user_id, "created": True, "name": payload.get("name")}

    service_app.add_middleware(
        ArgusASGIMiddleware,
        config=SensorConfig(service_name="orders-python-service"),
        buffer=buf,
        exporter=exporter,
        privacy=PrivacyPolicy.standard(),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=service_app),
        base_url="http://service.local",
    ) as client:
        responses = await asyncio.gather(
            *[
                client.get(
                    f"/api/v1/orders/ord_{i}",
                    headers={
                        "Authorization": f"Bearer secret-{i}",
                        "X-Principal-Id": f"usr_{i % 3}",
                        "X-Tool-Caller": "Claude Tool Caller",
                    },
                )
                for i in range(15)
            ],
            client.post("/api/v1/users/u_1", json={"name": "Alice"}),
        )

    assert all(r.status_code in (200, 201) for r in responses)
    await exporter.stop()

    topo = collector_state.build_topology()
    assert topo["kpis"]["active_endpoints"] == 2
    assert topo["kpis"]["dropped_events_total"] == 0
    assert topo["tool_callers"] == ["Claude Tool Caller"]
    endpoints = {ep["endpoint"]: ep for ep in topo["endpoints"]}
    assert endpoints["GET /api/v1/orders/{order_id}"]["request_count"] == 15
    assert endpoints["POST /api/v1/users/{user_id}"]["request_count"] == 1

    health = service_app.middleware_stack
    assert health is not None
