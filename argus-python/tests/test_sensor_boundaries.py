import json

import httpx
import pytest
from fastapi import FastAPI, Request, Response

from argus_python.config import SensorConfig
from argus_python.middleware import ArgusASGIMiddleware
from argus_python.privacy import PrivacyPolicy
from argus_python.schema import SchemaAccumulator, infer_schema_observation
from argus_python.scanners.inspector import PayloadInspector


def test_health_is_json():
    sensor = ArgusASGIMiddleware(FastAPI())
    assert json.loads(json.dumps(sensor.health()))["exporter"]["running"] is False


@pytest.mark.asyncio
async def test_minimal_does_not_repeat_principal_in_headers():
    app = FastAPI()

    @app.get("/")
    async def root():
        return {}

    from argus_python.config import SensorConfig

    sensor = ArgusASGIMiddleware(
        app,
        config=SensorConfig(
            enable_exporter=False,
            trust_identity_headers=True,
            privacy=PrivacyPolicy.minimal(),
        ),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        await client.get("/", headers={"x-principal-id": "synthetic-user"})
    event = sensor.buffer.drain_to(1)[0]
    assert event.principal_id
    assert "synthetic-user" not in json.dumps(event.to_wire_dict())


@pytest.mark.asyncio
async def test_mounted_prefix_and_encoded_bodies():
    app, child = FastAPI(), FastAPI()

    @child.post("/api/items/{item}")
    async def echo(item: str, request: Request):
        assert await request.body() == b"encoded"
        return Response(b"encoded", headers={"Content-Encoding": "br"})

    app.mount("/api", child)
    sensor = ArgusASGIMiddleware(app, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        async with client.stream("POST", "/api/api/items/1", content=b"encoded", headers={"Content-Encoding": "gzip"}) as response:
            assert response.status_code == 200
    event = sensor.buffer.drain_to(1)[0]
    assert event.route_template == "/api/api/items/{item}"
    assert not event.request_payload and not event.response_payload


@pytest.mark.asyncio
async def test_failed_startup_cleans_up():
    async def app(scope, receive, send):
        await receive()
        raise RuntimeError("startup failed")

    async def receive():
        return {"type": "lifespan.startup"}

    sensor = ArgusASGIMiddleware(app)
    try:
        with pytest.raises(RuntimeError, match="startup failed"):
            await sensor({"type": "lifespan"}, receive, None)
        assert not sensor.exporter.get_stats().running
    finally:
        await sensor.shutdown()


@pytest.mark.asyncio
async def test_sensor_applies_breaker_config(monkeypatch):
    async def unavailable(*args, **kwargs):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(httpx.AsyncClient, "post", unavailable)
    sensor = ArgusASGIMiddleware(FastAPI(), config=SensorConfig(failure_threshold=1, cooldown_seconds=0, enable_exporter=False))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        await client.get("/")
    await sensor.exporter.flush_once()
    await sensor.exporter.stop()
    assert sensor.exporter.get_stats().circuit_state == "HALF_OPEN"


@pytest.mark.parametrize("payload", ["[1,2]", '{"a":1,"b":2}'])
def test_sampling_limits_mark_partial_schema(payload):
    result = infer_schema_observation(payload, max_array_items=1, max_object_keys=1)
    assert result.truncated and result.status != "valid_json"


def test_incomplete_observations_are_not_accumulated():
    payload = json.dumps([1] * 256 + ["other"])
    acc = SchemaAccumulator()
    acc.observe(payload)
    assert acc.observation_count == 0
    assert PayloadInspector().inspect(payload).inspection_truncated


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_invalid_flush_intervals(value):
    with pytest.raises(ValueError):
        SensorConfig(flush_interval_seconds=value)


@pytest.mark.asyncio
async def test_one_shot_headers_reach_both_application_and_sensor():
    headers = [(b"content-type", b"text/plain"), (b"x-trace-id", b"test")]
    delivered = []

    async def app(scope, receive, send):
        assert list(scope["headers"]) == headers
        await send({"type": "http.response.start", "status": 200, "headers": iter(headers)})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(message):
        if "headers" in message:
            delivered.extend(message["headers"])

    sensor = ArgusASGIMiddleware(app, enable_exporter=False)
    await sensor({"type": "http", "headers": iter(headers)}, None, send)
    assert delivered == headers
    event = sensor.buffer.drain_to(1)[0]
    assert event.request_headers["x-trace-id"] == event.response_headers["x-trace-id"] == "test"


def test_custom_header_policy_respects_case_and_sensitive_markers():
    policy = PrivacyPolicy(additional_sensitive_headers=frozenset({"X-Account"}))
    assert policy.sanitize_headers({"x-account": "sample"})["x-account"] == "[REDACTED]"
    policy = PrivacyPolicy(header_mode="allowlist", allowed_headers=frozenset({"x-custom-token"}))
    assert policy.sanitize_headers({"x-custom-token": "sample"}) == {}


@pytest.mark.asyncio
async def test_benchmark_shutdown_does_not_enqueue_after_snapshot(monkeypatch):
    from benchmarks.uvicorn_bench_app import create_bench_app

    monkeypatch.setenv("ARGUS_BENCH_MODE", "export_disabled")
    app = create_bench_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        await client.get("/api/v1/orders/1")
        snapshot = (await client.post("/_bench/shutdown_sensor")).json()["sensor"]
        current = (await client.get("/_bench/metrics")).json()["sensor"]
    assert snapshot["events_enqueued"] == current["events_enqueued"] == 1
