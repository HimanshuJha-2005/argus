import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

from argus_python.collector import CollectorState, create_collector_app
from argus_python.telemetry import TelemetryEvent

GATE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "argus_ci_gate.py"


def _load_gate_module():
    spec = importlib.util.spec_from_file_location("argus_ci_gate", GATE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ci_gate_passes_when_clean_and_matching_contract():
    gate = _load_gate_module()
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/orders/{order_id}",
        path="/api/v1/orders/ord_1",
        response_status=200,
        duration_nanos=150_000,
        response_payload=b'{"orderId":"ord_1","status":"OK"}',
    )
    client.post("/v1/telemetry", json={"service": "orders", "runtime": "java", "events": [ev.to_wire_dict()]})
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {"/api/v1/orders/{order_id}": {"get": {"responses": {"200": {"description": "OK"}}}}},
        },
    )

    code = gate.evaluate_gate(
        topology=client.get("/v1/topology").json(),
        alerts=client.get("/v1/alerts").json()["alerts"],
    )
    assert code == 0


def test_ci_gate_fails_on_secret_leak():
    gate = _load_gate_module()
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/internal/dump",
        path="/api/v1/internal/dump",
        response_status=200,
        duration_nanos=150_000,
        response_payload=('{"key":"' + dummy_stripe + '"}').encode("utf-8"),
    )
    client.post("/v1/telemetry", json={"service": "orders", "runtime": "java", "events": [ev.to_wire_dict()]})

    code = gate.evaluate_gate(
        topology=client.get("/v1/topology").json(),
        alerts=client.get("/v1/alerts").json()["alerts"],
    )
    assert code == 1


def test_ci_gate_fails_on_shadow_endpoint_and_contract_drift():
    gate = _load_gate_module()
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/api/v1/items/{id}",
        path="/api/v1/items/999",
        response_status=500,
        duration_nanos=150_000,
        response_payload=b'{"error":"BOOM"}',
    )
    client.post("/v1/telemetry", json={"service": "orders", "runtime": "java", "events": [ev.to_wire_dict()]})
    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {"/api/v1/items/{id}": {"get": {"responses": {"200": {"description": "OK"}}}}},
        },
    )

    code = gate.evaluate_gate(
        topology=client.get("/v1/topology").json(),
        alerts=client.get("/v1/alerts").json()["alerts"],
    )
    assert code == 1


def test_ci_gate_reports_field_level_drift_reasons(capsys):
    gate = _load_gate_module()
    code = gate.evaluate_gate(
        topology={
            "kpis": {"shadow_endpoints": 0},
            "endpoints": [
                {
                    "endpoint": "POST /api/owners",
                    "has_drift": True,
                    "drift_reasons": ["HTTP 201: undocumented property 'debugToken'"],
                }
            ],
        },
        alerts=[],
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "debugToken" in out
