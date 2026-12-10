import asyncio
import json

import httpx
import pytest
from fastapi import FastAPI, Request
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse, StreamingResponse
from starlette.routing import Mount, Route

from argus_python import (
    ArgusASGIMiddleware,
    LoopbackExporter,
    PayloadInspector,
    PrivacyPolicy,
    TelemetryBuffer,
    TelemetryEvent,
)
from argus_python.privacy import has_content_encoding


def test_empty_and_bytearray_content_encoding_handling():
    assert has_content_encoding([(b"content-encoding", b"")]) is False
    assert has_content_encoding([(b"content-encoding", b"  identity  ")]) is False
    assert has_content_encoding([(bytearray(b"Content-Encoding"), bytearray(b"gzip"))]) is True


@pytest.mark.asyncio
async def test_starlette_raw_mount_does_not_duplicate_prefix():
    async def static_asgi(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"asset"})

    async def hello(request):
        return PlainTextResponse("hi " + request.path_params["name"])

    starlette_app = Starlette(
        routes=[
            Route("/hello/{name}", hello),
            Mount("/assets", app=static_asgi),
        ]
    )
    sensor = ArgusASGIMiddleware(starlette_app, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        r1 = await client.get("/hello/alice")
        r2 = await client.get("/assets/logo.png")

    assert r1.status_code == 200
    assert r2.status_code == 200
    events = sensor.buffer.drain_to(10)
    assert [e.route_template for e in events] == ["/hello/{name}", "/assets/{path}"]


@pytest.mark.asyncio
async def test_drop_all_headers_still_extracts_principal_when_not_masked():
    app = FastAPI()

    @app.get("/ping")
    async def ping():
        return {"ok": True}

    policy = PrivacyPolicy(header_mode="drop_all", mask_principal=False)
    sensor = ArgusASGIMiddleware(app, privacy=policy, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        await client.get(
            "/ping",
            headers={"X-Principal-Id": "usr_123", "X-Principal-Roles": "ADMIN,OPS"},
        )

    ev = sensor.buffer.drain_to(1)[0]
    assert ev.request_headers == {}
    assert ev.principal_id == "usr_123"
    assert ev.roles == ("ADMIN", "OPS")


@pytest.mark.asyncio
async def test_query_string_secrets_never_appear_in_path_or_route_template():
    app = FastAPI()

    @app.get("/items/{item_id}")
    async def item(item_id: str):
        return {"item": item_id}

    sensor = ArgusASGIMiddleware(app, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        await client.get("/items/42?api_key=sk_live_dummy_secret_value_123456")

    ev = sensor.buffer.drain_to(1)[0]
    wire = json.dumps(ev.to_wire_dict())
    assert ev.path == "/items/42"
    assert ev.route_template == "/items/{item_id}"
    assert "sk_live_dummy_secret_value_123456" not in wire


@pytest.mark.asyncio
async def test_repeated_lifespan_startup_shutdown_resets_flags_and_leaves_no_orphan_tasks():
    async def lifespan_app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return

    def ok_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ingested": 0})

    buf = TelemetryBuffer(capacity=64)
    exporter = LoopbackExporter(buf, transport=httpx.MockTransport(ok_transport))
    sensor = ArgusASGIMiddleware(lifespan_app, buffer=buf, exporter=exporter, enable_exporter=True)

    baseline_tasks = len(asyncio.all_tasks())
    for _ in range(3):
        msgs = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])

        async def recv():
            return next(msgs)

        async def send(msg):
            return None

        await sensor({"type": "lifespan"}, recv, send)
        stats = sensor.get_stats()
        assert stats.lifespan_started is True
        assert stats.lifespan_stopped is True
        assert exporter.get_stats().running is False

    # Starting again must clear lifespan_stopped
    await sensor.startup()
    assert sensor.get_stats().lifespan_stopped is False
    await sensor.shutdown()
    assert sensor.get_stats().lifespan_stopped is True
    assert len(asyncio.all_tasks()) == baseline_tasks


@pytest.mark.asyncio
async def test_client_disconnect_before_response_records_499():
    async def disconnect_app(scope, receive, send):
        msg = await receive()
        if msg["type"] == "http.disconnect":
            raise RuntimeError("client disconnected")

    sensor = ArgusASGIMiddleware(disconnect_app, enable_exporter=False)

    async def recv():
        return {"type": "http.disconnect"}

    async def send(msg):
        return None

    with pytest.raises(RuntimeError, match="client disconnected"):
        await sensor({"type": "http", "method": "GET", "path": "/stream", "headers": []}, recv, send)

    ev = sensor.buffer.drain_to(1)[0]
    assert ev.response_status == 499


@pytest.mark.asyncio
async def test_exporter_stop_drains_entire_buffer_above_3200_events():
    buf = TelemetryBuffer(capacity=4096)
    for i in range(3500):
        buf.offer(
            TelemetryEvent.create(
                http_method="GET",
                route_template="/ok",
                path="/ok",
                response_status=200,
                duration_nanos=100,
            )
        )

    delivered = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delivered
        body = json.loads(request.content.decode("utf-8"))
        delivered += len(body["events"])
        return httpx.Response(200, json={"ingested": len(body["events"])})

    exporter = LoopbackExporter(buf, batch_size=100, transport=httpx.MockTransport(handler))
    await exporter.stop()
    assert buf.size() == 0
    assert delivered == 3500


@pytest.mark.asyncio
async def test_exporter_ignores_http_proxy_env(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.1:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.1:8080")
    buf = TelemetryBuffer(capacity=16)
    buf.offer(
        TelemetryEvent.create(
            http_method="GET",
            route_template="/p",
            path="/p",
            response_status=200,
            duration_nanos=50,
        )
    )
    exporter = LoopbackExporter(
        buf,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ingested": 1})),
    )
    client = exporter._get_or_create_client()
    assert client._trust_env is False
    assert await exporter.flush_once() is True
    await exporter.stop()


def test_inspection_reports_never_expose_raw_secrets_or_pii():
    dummy_stripe = "sk" + "_live_dummy_test_sample_token_998124"
    dummy_aws = "AKIA" + "DUMMY123456789012"
    dummy_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.sig1234567890abcdef"
    dummy_db = "postgresql://synthuser:synthPass99!@localhost:5432/appdb"
    dummy_ssn = "123-45-6789"
    dummy_pan = "ABCDE1234F"
    dummy_card = "4532-0151-1283-0366"
    payload = json.dumps(
        {
            "stripe": dummy_stripe,
            "aws": dummy_aws,
            "jwt": dummy_jwt,
            "db": dummy_db,
            "ssn": dummy_ssn,
            "pan": dummy_pan,
            "card": dummy_card,
        }
    ).encode("utf-8")

    report = PayloadInspector().inspect(payload)
    assert report.has_leaks is True
    serialized = repr(report)
    for raw in (dummy_stripe, dummy_aws, dummy_jwt, dummy_db, "synthPass99!", dummy_ssn, dummy_pan, dummy_card):
        assert raw not in serialized


@pytest.mark.asyncio
async def test_streaming_mid_body_exception_and_large_multibyte_body():
    app = FastAPI()

    @app.get("/stream-fail")
    async def stream_fail():
        async def gen():
            yield b'{"chunk":1}'
            raise RuntimeError("stream aborted")

        return StreamingResponse(gen(), media_type="application/json")

    @app.post("/huge")
    async def huge(request: Request):
        _ = await request.body()
        return PlainTextResponse("ok")

    sensor = ArgusASGIMiddleware(app, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=sensor), base_url="http://test") as client:
        with pytest.raises(RuntimeError, match="stream aborted"):
            await client.get("/stream-fail")
        r = await client.post("/huge", content=("🚀" * 30_000).encode("utf-8"))
        assert r.status_code == 200

    events = sensor.buffer.drain_to(10)
    assert len(events) == 2
    assert events[0].response_status == 200
    assert events[0].response_payload == b'{"chunk":1}'
    assert len(events[1].request_payload) == 65_536
    assert events[1].payload_truncated is True
