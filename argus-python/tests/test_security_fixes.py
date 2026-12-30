"""Regression tests for security audit findings across scanners, privacy, middleware, and collector."""

from __future__ import annotations

import time

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from argus_python.collector import CollectorState, create_collector_app
from argus_python.config import SensorConfig
from argus_python.middleware import ArgusASGIMiddleware
from argus_python.privacy import PrivacyPolicy, mask_principal_id
from argus_python.scanners.inspector import PayloadInspector
from argus_python.scanners.models import Severity
from argus_python.scanners.pii import scan_pii
from argus_python.scanners.secrets import scan_secrets
from argus_python.schema import SchemaAccumulator, infer_json_schema
from argus_python.telemetry import TelemetryEvent


def test_email_and_db_uri_redos_complete_in_linear_time():
    inspector = PayloadInspector()
    email_payload = ("a" * 65535) + "@"
    db_payload = "amqp://" * 9362

    t0 = time.perf_counter()
    assert scan_pii(email_payload) == []
    assert scan_secrets(db_payload) == []
    report1 = inspector.inspect(email_payload)
    report2 = inspector.inspect(db_payload)
    elapsed = time.perf_counter() - t0

    assert report1.has_leaks is False
    assert report2.has_leaks is False
    assert elapsed < 1.0


def test_many_overlapping_matches_and_severity_priority_under_max_findings():
    inspector = PayloadInspector()
    many_emails = "a@b.co," * 9362
    t0 = time.perf_counter()
    email_report = inspector.inspect(many_emails)
    assert time.perf_counter() - t0 < 1.0
    assert email_report.has_leaks is True

    phones = " ".join(f"555-010-{1000 + i}" for i in range(120))
    pem_and_phones = f"{phones} -----BEGIN PRIVATE KEY-----"
    prio_report = inspector.inspect(pem_and_phones)
    assert any(f.severity == Severity.CRITICAL for f in prio_report.findings)


def test_json_escaped_secrets_detected_and_sensitive_keys_redacted():
    escaped_payload = '{"url":"postgres:\\/\\/admin:pass@db.internal:5432/app","AKIA1234567890ABCDEF":"val"}'
    report = PayloadInspector().inspect(escaped_payload)
    assert report.has_leaks is True
    assert any("Database Connection String" in f.description for f in report.findings)

    schema = infer_json_schema(escaped_payload)
    assert "AKIA1234567890ABCDEF" not in schema.get("properties", {})
    assert "<redacted_key>" in schema.get("properties", {})


def test_schema_accumulator_bounds_total_properties():
    acc = SchemaAccumulator(max_total_properties=10)
    for batch_idx in range(5):
        keys = ", ".join(f'"k_{batch_idx}_{i}": 1' for i in range(4))
        acc.observe("{" + keys + "}")
    assert len(acc.schema.get("properties", {})) <= 10


def test_collector_blocks_dns_rebinding_csrf_and_enforces_token_and_bounds():
    app = create_collector_app(auth_token="secret-token")
    client = TestClient(app)

    # Unauthenticated /v1/* rejected; /health allowed
    assert client.get("/health").status_code == 200
    assert client.get("/v1/topology").status_code == 401

    auth = {"Authorization": "Bearer secret-token"}

    # DNS rebinding Host rejected
    bad_host = client.get("/v1/topology", headers={**auth, "Host": "evil.example:4319"})
    assert bad_host.status_code == 400

    # Cross-origin / simple text/plain CSRF rejected
    bad_origin = client.post(
        "/v1/reset",
        headers={**auth, "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    bad_ct = client.post(
        "/v1/contract",
        content='{"paths":{}}',
        headers={**auth, "Content-Type": "text/plain"},
    )
    assert bad_ct.status_code == 415

    # Invalid contract does not corrupt valid contract
    assert client.post("/v1/contract", json={"paths": {}}, headers=auth).status_code == 200
    assert client.post("/v1/contract", json={"paths": "not-a-dict"}, headers=auth).status_code == 422

    # Extreme duration does not overflow float conversion
    ev = TelemetryEvent.create(
        http_method="GET",
        route_template="/ok",
        path="/ok",
        response_status=200,
        duration_nanos=10**320,
        response_payload=b"x" * 70_000,
        payload_truncated=True,
    )
    res = client.post(
        "/v1/telemetry",
        json={"service": "svc", "events": [ev.to_wire_dict()]},
        headers=auth,
    )
    assert res.status_code == 200
    topo = client.get("/v1/topology", headers=auth).json()
    assert topo["kpis"]["incomplete_inspections_total"] == 1
    assert topo["endpoints"][0]["p99_ms"] > 0


@pytest.mark.asyncio
async def test_minimal_mode_redacts_literal_path_and_uses_keyed_pseudonym():
    p1 = PrivacyPolicy.minimal(pseudonym_key=b"key-one")
    p2 = PrivacyPolicy.minimal(pseudonym_key=b"key-two")
    assert mask_principal_id("alice", key=p1.pseudonym_key) != mask_principal_id(
        "alice", key=p2.pseudonym_key
    )

    app = FastAPI()

    @app.get("/users/{user_id}")
    async def get_user(user_id: str):
        return {"user_id": user_id}

    sensor = ArgusASGIMiddleware(
        app,
        config=SensorConfig(enable_exporter=False, privacy=p1),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        await client.get("/users/secret-token-123")
    ev = sensor.buffer.drain_to(1)[0]
    assert ev.path == "/users/{user_id}"


def test_python_inspector_handles_bom_duplicate_keys_top_level_string_truncation_and_parse_errors():
    escaped_stripe = "\\u0073k_live_dummy_test_sample_token_998124"

    # Leading UTF-8 BOM
    bom_bytes = ("\ufeff" + '{"k":"' + escaped_stripe + '"}').encode("utf-8")
    bom_report = PayloadInspector().inspect(bom_bytes)
    assert bom_report.has_leaks is True
    assert bom_report.inferred_schema.get("type") == "object"

    # Duplicate JSON keys hiding escaped secret in earlier value
    dup_payload = '{"a":"' + escaped_stripe + '","a":"safe"}'
    dup_report = PayloadInspector().inspect(dup_payload)
    assert dup_report.has_leaks is True

    # Top-level JSON string literal
    str_report = PayloadInspector().inspect('"' + escaped_stripe + '"')
    assert str_report.has_leaks is True

    # More than 1024 benign strings before escaped secret sets inspection_truncated
    many_strings = "[" + ",".join('"x"' for _ in range(1050)) + ',"' + escaped_stripe + '"]'
    many_report = PayloadInspector().inspect(many_strings)
    assert many_report.inspection_truncated is True

    # Malformed JSON with backslash sets inspection_truncated
    broken_report = PayloadInspector().inspect('{"a":"' + escaped_stripe + '"')
    assert broken_report.inspection_truncated is True


def test_schema_anyof_property_cap_key_redaction_and_drift_detection():
    # Expanded key redaction
    rk_key = "rk" + "_live_123456789012345678901234"
    jwt_key = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig"
    schema = infer_json_schema('{"' + rk_key + '":1,"' + jwt_key + '":2,"123-45-6789":3}')
    props = schema.get("properties", {})
    assert rk_key not in props
    assert jwt_key not in props
    assert "123-45-6789" not in props
    assert "<redacted_key>" in props

    # anyOf bypass of property cap fixed
    acc = SchemaAccumulator(max_total_properties=10)
    acc.observe('"plain"')
    for batch_idx in range(5):
        keys = ", ".join(f'"k_{batch_idx}_{i}": 1' for i in range(4))
        acc.observe("{" + keys + "}")
    from argus_python.schema import _count_schema_properties
    assert _count_schema_properties(acc.schema) <= 10

    # anyOf bypass of contract drift detection fixed
    state = CollectorState()
    contract = {
        "openapi": "3.1.0",
        "paths": {
            "/mix": {
                "post": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"ok": {"type": "boolean"}},
                                        "additionalProperties": False,
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    state.set_contract(contract)
    from argus_python.collector import TelemetryBatchIn
    ev1 = TelemetryEvent.create(
        http_method="POST", route_template="/mix", path="/mix", response_status=200,
        duration_nanos=1000, response_payload=b'"hello"',
    )
    ev2 = TelemetryEvent.create(
        http_method="POST", route_template="/mix", path="/mix", response_status=200,
        duration_nanos=1000, response_payload=b'{"ok":true,"extraField":1}',
    )
    state.ingest_batch(TelemetryBatchIn(service="svc", events=[ev1.to_wire_dict(), ev2.to_wire_dict()]))
    topo = state.build_topology()
    ep = topo["endpoints"][0]
    assert ep["has_drift"] is True


def test_privacy_auto_key_telemetry_bound_and_auth_context_check():
    # PrivacyPolicy(mask_principal=True) generates random pseudonym_key
    p1 = PrivacyPolicy(mask_principal=True)
    p2 = PrivacyPolicy(mask_principal=True)
    assert p1.pseudonym_key is not None and len(p1.pseudonym_key) == 32
    assert p1.pseudonym_key != p2.pseudonym_key

    # TelemetryEvent.from_wire_dict bounds oversized base64 payload before full decode
    import base64
    from argus_python.telemetry import _decode_wire_payload, MAX_PAYLOAD_BYTES
    huge_b64 = base64.b64encode(b"A" * (MAX_PAYLOAD_BYTES * 4)).decode("ascii")
    decoded = _decode_wire_payload(huge_b64)
    assert len(decoded) <= MAX_PAYLOAD_BYTES + 1

    # _extract_auth_context skips unauthenticated user/scopes
    from types import SimpleNamespace
    from argus_python.middleware import _extract_auth_context
    scope = {
        "user": SimpleNamespace(is_authenticated=False, username="guest"),
        "auth": SimpleNamespace(scopes=["public"]),
    }
    assert _extract_auth_context(scope) == ("", ())


@pytest.mark.asyncio
async def test_exporter_includes_producer_id_and_export_failed_events_total():
    import json
    from argus_python.buffer import TelemetryBuffer
    from argus_python.exporter import LoopbackExporter

    buf = TelemetryBuffer(capacity=16)
    buf.offer(TelemetryEvent.create(http_method="GET", route_template="/a", path="/a", response_status=200, duration_nanos=1))
    seen_batches: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_batches.append(json.loads(request.content.decode("utf-8")))
        if len(seen_batches) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"ingested": 1})

    exp = LoopbackExporter(buf, batch_size=1, transport=httpx.MockTransport(handler))
    assert await exp.flush_once() is False
    buf.offer(TelemetryEvent.create(http_method="GET", route_template="/b", path="/b", response_status=200, duration_nanos=1))
    assert await exp.flush_once() is True
    assert len(seen_batches) == 2
    assert seen_batches[1]["producer_id"].startswith("python-")
    assert seen_batches[1]["export_failed_events_total"] == 1
    await exp.stop()


def test_gate_fails_closed_on_incomplete_kpis_and_blocks_bad_urls(capsys):
    from argus_python import gate

    clean_topo = {"kpis": {"shadow_endpoints": 0}, "endpoints": []}
    assert gate.evaluate_gate(topology=clean_topo, alerts=[]) == 0
    for kpi_key in (
        "dropped_events_total",
        "export_failed_events_total",
        "endpoint_table_drops_total",
    ):
        bad_topo = {"kpis": {"shadow_endpoints": 0, kpi_key: 1}, "endpoints": []}
        assert gate.evaluate_gate(topology=bad_topo, alerts=[]) == 1

    trunc_topo = {"kpis": {"shadow_endpoints": 0, "incomplete_inspections_total": 2}, "endpoints": []}
    assert gate.evaluate_gate(topology=trunc_topo, alerts=[]) == 0
    out = capsys.readouterr().out
    assert "2 MB" in out
    assert "--strict-incomplete" in out
    assert gate.evaluate_gate(topology=trunc_topo, alerts=[], fail_on_truncated=True) == 1

    with pytest.raises(ValueError, match="scheme"):
        gate.http_json("file:///etc/passwd")
    with pytest.raises(ValueError, match="loopback"):
        gate.http_json("https://example.com/v1/topology")


def test_gate_http_json_bypasses_proxy_env(monkeypatch):
    import urllib.request
    from argus_python import gate

    installed_handlers = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b'{"status":"ok"}'

    class FakeOpener:
        def open(self, req, timeout=5):
            return FakeResp()

    def spy_build_opener(*handlers):
        installed_handlers.extend(handlers)
        return FakeOpener()

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setattr(urllib.request, "build_opener", spy_build_opener)
    assert gate.http_json("http://127.0.0.1:4319/health") == {"status": "ok"}
    assert any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in installed_handlers)


def test_collector_cors_preflight_body_cap_nested_validation_ref_depth_and_malformed_event():
    from argus_python.collector import MAX_ENDPOINTS, MAX_TELEMETRY_BODY_BYTES

    app = create_collector_app(auth_token="tok")
    client = TestClient(app)
    auth = {"Authorization": "Bearer tok"}

    # CORS OPTIONS preflight not blocked by 401 when token auth is enabled
    preflight = client.options(
        "/v1/topology",
        headers={
            "Origin": "http://localhost:4000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 200

    # Large valid contract (> 2 MiB) accepted cleanly for real startup OpenAPI specs
    large_paths = {f"/r{i}": {"get": {"responses": {"200": {"description": "ok"}}}} for i in range(6000)}
    large_contract = {"openapi": "3.1.0", "paths": large_paths, "x-pad": "x" * (2 * 1024 * 1024)}
    resp_large = client.post(
        "/v1/contract",
        json=large_contract,
        headers=auth,
    )
    assert resp_large.status_code == 200

    # Oversized telemetry batch still rejected with 413
    oversized_telemetry = '{"service":"svc","events":[],"pad":"' + ("x" * (MAX_TELEMETRY_BODY_BYTES + 10)) + '"}'
    resp_413 = client.post(
        "/v1/telemetry",
        content=oversized_telemetry,
        headers={**auth, "Content-Type": "application/json"},
    )
    assert resp_413.status_code == 413

    # Malformed nested contract rejected with 422 (no 500 or poisoning)
    bad_resp = client.post(
        "/v1/contract",
        json={"paths": {"/x": {"get": {"responses": "not-a-dict"}}}},
        headers=auth,
    )
    assert bad_resp.status_code == 422

    bad_req = client.post(
        "/v1/contract",
        json={"paths": {"/x": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"type": "object", "required": [123]}}}}}}}}},
        headers=auth,
    )
    assert bad_req.status_code == 422

    # Deep $ref chain does not raise RecursionError
    schemas = {f"S{i}": {"$ref": f"#/components/schemas/S{i+1}"} for i in range(1200)}
    schemas["S1200"] = {"type": "object"}
    deep_contract = {
        "paths": {"/deep": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/S0"}}}}}}}},
        "components": {"schemas": schemas},
    }
    deep_res = client.post("/v1/contract", json=deep_contract, headers=auth)
    assert deep_res.status_code == 200

    # Malformed event skipped without aborting valid sibling event
    valid_ev = TelemetryEvent.create(
        http_method="GET", route_template="/ok", path="/ok", response_status=200, duration_nanos=100,
    ).to_wire_dict()
    malformed_ev = {"http_method": "GET", "route_template": "/bad", "response_status": "not-an-int"}
    ingest_res = client.post(
        "/v1/telemetry",
        json={"service": "svc", "events": [malformed_ev, valid_ev]},
        headers=auth,
    )
    assert ingest_res.status_code == 200
    assert ingest_res.json()["ingested"] == 1

    # Endpoint table drop counter increments past MAX_ENDPOINTS
    state = CollectorState()
    from argus_python.collector import TelemetryBatchIn
    for start in range(0, MAX_ENDPOINTS + 5, 500):
        batch_evs = [
            TelemetryEvent.create(
                http_method="GET", route_template=f"/r/{i}", path=f"/r/{i}", response_status=200, duration_nanos=1,
            ).to_wire_dict()
            for i in range(start, min(start + 500, MAX_ENDPOINTS + 5))
        ]
        state.ingest_batch(TelemetryBatchIn(service="svc", events=batch_evs))
    assert state.build_topology()["kpis"]["endpoint_table_drops_total"] == 5
