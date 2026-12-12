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
