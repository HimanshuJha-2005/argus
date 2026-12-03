import base64
from fastapi.testclient import TestClient

from argus_python.collector import CollectorState, create_collector_app
from argus_python.telemetry import TelemetryEvent


def test_collector_ingests_detects_leaks_and_synthesizes_openapi():
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    clean_event = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{order_id}",
        path="/api/v1/orders/ord_100",
        response_status=200,
        duration_nanos=220_000,
        principal_id="usr_alice",
        roles=["USER"],
        request_headers={"x-tool-caller": "Claude Tool Caller"},
        response_payload=b'{"orderId":"ord_100","status":"CONFIRMED"}',
    )
    leaky_event = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/internal/dump",
        path="/api/v1/internal/dump",
        response_status=200,
        duration_nanos=310_000,
        response_payload=('{"stripeKey":"' + dummy_stripe + '","email":"ops@startup.io"}').encode("utf-8"),
    )

    res = client.post(
        "/v1/telemetry",
        json={
            "service": "orders-python-service",
            "runtime": "python-asgi",
            "events": [clean_event.to_wire_dict(), leaky_event.to_wire_dict()],
        },
    )
    assert res.status_code == 200
    assert res.json()["ingested"] == 2

    # Upload contract missing /api/v1/internal/dump to trigger Shadow Endpoint detection
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {
                "/api/v1/orders/{order_id}": {
                    "get": {"responses": {"200": {"description": "OK"}}}
                }
            },
        },
    )

    topo = client.get("/v1/topology").json()
    assert topo["kpis"]["active_endpoints"] == 2
    assert topo["kpis"]["shadow_endpoints"] == 1
    assert topo["kpis"]["active_leaks"] >= 2
    assert topo["tool_callers"] == ["Claude Tool Caller"]

    alerts = client.get("/v1/alerts").json()["alerts"]
    assert any(a["category"] == "SECRET_LEAK" for a in alerts)
    assert any(a["category"] == "PII_LEAK" for a in alerts)
    assert all(dummy_stripe not in a["matched_sample"] for a in alerts)

    spec = client.get("/v1/openapi.json").json()
    assert spec["openapi"] == "3.1.0"
    assert "/api/v1/orders/{order_id}" in spec["paths"]
