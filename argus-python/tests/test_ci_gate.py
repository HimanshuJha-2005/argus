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


def test_ci_gate_applies_min_severity_and_ignore_policy():
    gate = _load_gate_module()
    alerts = [
        {
            "endpoint": "GET /api/owners",
            "category": "PII_LEAK",
            "severity": "MEDIUM",
            "description": "Email Address (response)",
        },
        {
            "endpoint": "POST /api/users/login",
            "category": "SECRET_LEAK",
            "severity": "HIGH",
            "description": "JSON Web Token (JWT) (response)",
        },
    ]
    topo = {"kpis": {"shadow_endpoints": 0}, "endpoints": []}

    # Without policy, both fail
    assert gate.evaluate_gate(topology=topo, alerts=alerts) == 1

    # With min_severity="HIGH" + ignore rule for JWT on /login, gate passes cleanly
    policy = {
        "min_severity": "HIGH",
        "ignore_alerts": [{"endpoint": "POST /api/users/login", "description_contains": "JSON Web Token"}],
    }
    assert gate.evaluate_gate(topology=topo, alerts=alerts, policy=policy) == 0

    # Unsuppressed HIGH/CRITICAL alert on another endpoint still fails
    leak_alerts = alerts + [
        {
            "endpoint": "GET /api/debug/env",
            "category": "SECRET_LEAK",
            "severity": "CRITICAL",
            "description": "Stripe API Key (response)",
        }
    ]
    assert gate.evaluate_gate(topology=topo, alerts=leak_alerts, policy=policy) == 1


def test_ci_gate_compacts_contract_bloat_and_preserves_schema_properties(tmp_path: Path, monkeypatch):
    import json
    from argus_python import gate

    contract_file = tmp_path / "openapi.json"
    contract_file.write_text(
        json.dumps(
            {
                "openapi": "3.1.0",
                "tags": [{"name": "chat"}],
                "externalDocs": {"url": "https://example.com"},
                "x-custom": "drop-me",
                "paths": {
                    "/items": {
                        "get": {
                            "summary": "Verbose summary",
                            "description": "Long markdown docs " * 100,
                            "responses": {
                                "200": {
                                    "description": "OK",
                                    "content": {
                                        "application/json": {
                                            "example": {"summary": "ex"},
                                            "schema": {
                                                "type": "object",
                                                "properties": {
                                                    "summary": {"type": "string", "description": "User summary field"},
                                                    "description": {"type": "string", "examples": ["desc"]},
                                                },
                                                "required": ["summary", "description"],
                                            },
                                        }
                                    },
                                }
                            },
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    posted: list[dict] = []

    def fake_http_json(url: str, *, method: str = "GET", body=None):
        if url.endswith("/v1/contract"):
            posted.append(body)
            return {"status": "contract_loaded"}
        if "/v1/topology" in url:
            return {"kpis": {"shadow_endpoints": 0}, "endpoints": []}
        if "/v1/alerts" in url:
            return {"alerts": []}
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(gate, "http_json", fake_http_json)
    assert gate.run_gate(contract=contract_file) == 0
    assert len(posted) == 1
    sent = posted[0]
    assert "tags" not in sent
    assert "externalDocs" not in sent
    assert "x-custom" not in sent
    op = sent["paths"]["/items"]["get"]
    assert "summary" not in op
    assert "description" not in op
    media = op["responses"]["200"]["content"]["application/json"]
    assert "example" not in media
    props = media["schema"]["properties"]
    assert "summary" in props
    assert "description" in props
    assert "description" not in props["summary"]
    assert "examples" not in props["description"]


def test_ci_gate_does_not_flag_framework_openapi_meta_routes_as_shadow():
    gate = _load_gate_module()
    state = CollectorState()
    app = create_collector_app(state)
    client = TestClient(app)

    for path in ("/openapi.json", "/docs", "/redoc"):
        ev = TelemetryEvent.create(
            http_method="GET",
            route_template=path,
            path=path,
            response_status=200,
            duration_nanos=500_000,
        )
        client.post("/v1/telemetry", json={"service": "svc", "runtime": "python", "events": [ev.to_wire_dict()]})

    client.post(
        "/v1/contract",
        json={
            "openapi": "3.1.0",
            "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
        },
    )

    code = gate.evaluate_gate(
        topology=client.get("/v1/topology?service=svc").json(),
        alerts=client.get("/v1/alerts?service=svc").json()["alerts"],
    )
    assert code == 0

    # Real undocumented endpoints are still flagged as Shadow Endpoints
    shadow_ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/actuator/health",
        path="/actuator/health",
        response_status=200,
        duration_nanos=100_000,
    )
    client.post("/v1/telemetry", json={"service": "svc", "runtime": "python", "events": [shadow_ev.to_wire_dict()]})
    assert (
        gate.evaluate_gate(
            topology=client.get("/v1/topology?service=svc").json(),
            alerts=client.get("/v1/alerts?service=svc").json()["alerts"],
        )
        == 1
    )


def test_ci_gate_rejects_empty_or_invalid_policy_rules(tmp_path: Path):
    import json
    import pytest
    from argus_python import gate

    topo = {"kpis": {"shadow_endpoints": 0}, "endpoints": []}
    alerts = [{"endpoint": "GET /x", "category": "SECRET_LEAK", "severity": "CRITICAL", "description": "leak"}]

    for bad_policy in (
        {"ignore_alerts": [{}]},
        {"ignore_alerts": [{"unknown_key": "x"}]},
        {"ignore_alerts": ["not-a-dict"]},
        {"ignore_alerts": [{"endpoint": "GET /x", "severity": "EXTREME"}]},
        {"min_severity": "BOGUS"},
        {"unknown_top_key": True},
        {"ignore_routes": "GET /x"},
    ):
        with pytest.raises(ValueError):
            gate.evaluate_gate(topology=topo, alerts=alerts, policy=bad_policy)

    bad_file = tmp_path / "bad_policy.json"
    bad_file.write_text(json.dumps({"ignore_alerts": [{}]}), encoding="utf-8")
    with pytest.raises(ValueError):
        gate.load_policy(bad_file)


def test_gate_ignore_routes_matches_template_with_or_without_method():
    from argus_python import gate

    topo = {"kpis": {"shadow_endpoints": 0}, "endpoints": [{"endpoint": "GET /users/{id}"}]}
    alerts = [{"endpoint": "GET /users/{id}", "category": "PII_LEAK", "severity": "HIGH", "description": "Email"}]
    policy = {"ignore_routes": ["/users/*"]}
    assert gate.evaluate_gate(topology=topo, alerts=alerts, policy=policy) == 0
