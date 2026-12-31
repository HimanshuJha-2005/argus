import asyncio
import httpx
import pytest
from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse, StreamingResponse

from argus_python.buffer import TelemetryBuffer
from argus_python.config import SensorConfig
from argus_python.middleware import ArgusASGIMiddleware
from argus_python.privacy import PrivacyPolicy


def _make_app(buffer: TelemetryBuffer) -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/orders/{order_id}")
    async def get_order(order_id: str):
        return {"orderId": order_id, "status": "CONFIRMED"}

    @app.post("/api/v1/users/{user_id}", status_code=201)
    async def create_user(user_id: str, payload: dict):
        return {"userId": user_id, "received": list(payload.keys())}

    @app.get("/api/v1/oversized")
    async def oversized():
        return JSONResponse({"blob": "x" * 2_200_000})

    @app.get("/api/v1/medium")
    async def medium():
        return JSONResponse({"blob": "x" * 100_000})

    app.add_middleware(ArgusASGIMiddleware, buffer=buffer, enable_exporter=False)
    return app


@pytest.mark.asyncio
async def test_extracts_route_template_and_literal_path():
    buf = TelemetryBuffer(capacity=64)
    app = _make_app(buf)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get(
            "/api/v1/orders/ord_998124",
            headers={"X-Principal-Id": "usr_77", "X-Principal-Roles": "USER,BUYER"},
        )

    assert res.status_code == 200
    events = buf.drain_to(10)
    assert len(events) == 1
    ev = events[0]
    assert ev.http_method == "GET"
    assert ev.route_template == "/api/v1/orders/{order_id}"
    assert ev.path == "/api/v1/orders/ord_998124"
    assert ev.response_status == 200
    assert ev.principal_id == ""
    assert ev.roles == ()
    assert ev.duration_nanos > 0
    assert b"CONFIRMED" in ev.response_payload
    assert ev.payload_truncated is False

    trusted_buf = TelemetryBuffer(capacity=64)
    trusted_app = FastAPI()

    @trusted_app.get("/api/v1/orders/{order_id}")
    async def get_order_trusted(order_id: str):
        return {"order_id": order_id, "status": "CONFIRMED"}

    trusted_app.add_middleware(
        ArgusASGIMiddleware,
        buffer=trusted_buf,
        config=SensorConfig(enable_exporter=False, trust_identity_headers=True),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=trusted_app), base_url="http://test") as client:
        await client.get(
            "/api/v1/orders/ord_998124",
            headers={"X-Principal-Id": "usr_77", "X-Principal-Roles": "USER,BUYER"},
        )
    trusted_ev = trusted_buf.drain_to(10)[0]
    assert trusted_ev.principal_id == "usr_77"
    assert trusted_ev.roles == ("USER", "BUYER")


@pytest.mark.asyncio
async def test_captures_post_request_payload():
    buf = TelemetryBuffer(capacity=64)
    app = _make_app(buf)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/v1/users/usr_12", json={"name": "Alice", "role": "LEAD"})

    assert res.status_code == 201
    events = buf.drain_to(10)
    assert len(events) == 1
    ev = events[0]
    assert ev.http_method == "POST"
    assert ev.route_template == "/api/v1/users/{user_id}"
    assert b"Alice" in ev.request_payload


@pytest.mark.asyncio
async def test_caps_payload_at_l2_and_downgrades_to_l1_under_pressure():
    buf = TelemetryBuffer(capacity=64)
    app = _make_app(buf)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res_med = await client.get("/api/v1/medium")
        res_big = await client.get("/api/v1/oversized")

    assert res_med.status_code == 200
    assert res_big.status_code == 200
    events = buf.drain_to(10)
    assert len(events) == 2
    assert len(events[0].response_payload) > 65_536
    assert events[0].payload_truncated is False
    assert len(events[1].response_payload) == 2_097_152
    assert events[1].payload_truncated is True

    # Under >= 50% ring-buffer byte pressure, sensor falls back to L1 (256 KB)
    from argus_python.telemetry import TelemetryEvent

    pressured_buf = TelemetryBuffer(capacity=64, max_bytes=2 * 1024 * 1024)
    pressured_buf.offer(
        TelemetryEvent.create(
            http_method="GET",
            route_template="/seed",
            path="/seed",
            response_status=200,
            duration_nanos=1,
            response_payload=b"p" * (1_100_000),
        )
    )
    pressured_app = FastAPI()

    @pressured_app.get("/api/v1/half-mb")
    async def half_mb():
        return JSONResponse({"blob": "x" * 524_288})

    pressured_app.add_middleware(ArgusASGIMiddleware, buffer=pressured_buf, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pressured_app), base_url="http://test") as client:
        res_l1 = await client.get("/api/v1/half-mb")
    assert res_l1.status_code == 200
    drained = pressured_buf.drain_to(10)
    assert len(drained[1].response_payload) == 262_144
    assert drained[1].payload_truncated is True


@pytest.mark.asyncio
async def test_silent_failure_never_breaks_host_request():
    class BrokenBuffer(TelemetryBuffer):
        def offer(self, event):
            raise RuntimeError("boom")

    app = FastAPI()

    @app.get("/health")
    async def health():
        return {"ok": True}

    app.add_middleware(ArgusASGIMiddleware, buffer=BrokenBuffer(capacity=16), enable_exporter=False)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health")

    assert res.status_code == 200
    assert res.json() == {"ok": True}


@pytest.mark.asyncio
async def test_route_template_handles_path_converters_mounts_and_404():
    buf = TelemetryBuffer(capacity=64)
    app = FastAPI()

    @app.get("/api/v1/items/{item_id:int}")
    async def get_item(item_id: int):
        return {"item_id": item_id}

    sub = FastAPI()

    @sub.get("/widgets/{widget_id:int}")
    async def get_widget(widget_id: int):
        return {"widget_id": widget_id}

    app.mount("/sub", sub)
    app.add_middleware(ArgusASGIMiddleware, buffer=buf, enable_exporter=False)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.get("/api/v1/items/42")
        r2 = await client.get("/sub/widgets/7")
        r3 = await client.get("/missing/123")

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 404

    events = buf.drain_to(10)
    assert [e.route_template for e in events] == [
        "/api/v1/items/{item_id}",
        "/sub/widgets/{widget_id}",
        "/_unmatched",
    ]
    assert [e.path for e in events] == [
        "/api/v1/items/42",
        "/sub/widgets/7",
        "/missing/123",
    ]


@pytest.mark.asyncio
async def test_redacts_sensitive_headers_by_default_and_skips_binary_bodies():
    buf = TelemetryBuffer(capacity=64)
    app = FastAPI()

    @app.post("/upload")
    async def upload():
        return JSONResponse(
            {"ok": True},
            headers={"Set-Cookie": "sid=secret_cookie_val", "X-Trace-Id": "tr-1"},
        )

    app.add_middleware(ArgusASGIMiddleware, buffer=buf, enable_exporter=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/upload",
            content=b"\x89PNG\r\n\x1a\nbinarydata",
            headers={
                "Content-Type": "application/octet-stream",
                "Authorization": "Bearer secret-token-xyz",
                "Cookie": "auth=secret-cookie",
            },
        )

    assert res.status_code == 200
    events = buf.drain_to(10)
    assert len(events) == 1
    ev = events[0]
    assert ev.request_headers["authorization"] == "[REDACTED]"
    assert ev.request_headers["cookie"] == "[REDACTED]"
    assert ev.response_headers["set-cookie"] == "[REDACTED]"
    assert ev.response_headers["x-trace-id"] == "tr-1"
    assert ev.request_payload == b""
    assert ev.response_payload == b'{"ok":true}'


@pytest.mark.asyncio
async def test_streaming_and_exact_64kb_boundary_and_chunked_request():
    buf = TelemetryBuffer(capacity=64)

    async def raw_asgi(scope, receive, send):
        chunks = []
        while True:
            msg = await receive()
            if msg["type"] == "http.request":
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"a" * 32_768, "more_body": True})
        await send({"type": "http.response.body", "body": b"b" * 32_768, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    middleware = ArgusASGIMiddleware(raw_asgi, buffer=buf, enable_exporter=False)

    req_messages = iter(
        [
            {"type": "http.request", "body": b"part1-", "more_body": True},
            {"type": "http.request", "body": b"part2", "more_body": False},
        ]
    )
    sent = []

    async def receive():
        return next(req_messages)

    async def send(msg):
        sent.append(msg)

    await middleware({"type": "http", "method": "POST", "path": "/stream", "headers": []}, receive, send)
    assert len(sent) == 4
    ev = buf.drain_to(1)[0]
    assert ev.request_payload == b"part1-part2"
    assert len(ev.response_payload) == 65_536
    assert ev.payload_truncated is False


@pytest.mark.asyncio
async def test_truncated_request_still_captures_response_and_ignores_extra_req_chunks():
    buf = TelemetryBuffer(capacity=16)

    async def raw_asgi(scope, receive, send):
        while True:
            msg = await receive()
            if msg["type"] == "http.request" and not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

    middleware = ArgusASGIMiddleware(
        raw_asgi,
        buffer=buf,
        config=SensorConfig(max_payload_bytes=16, enable_exporter=False),
    )
    req_messages = iter(
        [
            {"type": "http.request", "body": b"0123456789abcdefghij", "more_body": True},
            {"type": "http.request", "body": b"tail-ignored", "more_body": False},
        ]
    )

    async def receive():
        return next(req_messages)

    async def send(msg):
        return None

    await middleware({"type": "http", "method": "POST", "path": "/cap", "headers": []}, receive, send)
    ev = buf.drain_to(1)[0]
    assert ev.request_payload == b"0123456789abcdef"
    assert ev.response_payload == b'{"ok":true}'
    assert ev.payload_truncated is True


@pytest.mark.asyncio
async def test_app_exception_and_cancellation_preserved_and_receive_send_isolated():
    buf = TelemetryBuffer(capacity=64)

    async def crashing_app(scope, receive, send):
        await receive()
        if scope["path"] == "/crash":
            raise ValueError("host app error")
        raise asyncio.CancelledError()

    middleware = ArgusASGIMiddleware(crashing_app, buffer=buf, enable_exporter=False)

    async def weird_receive():
        return {"type": "http.request", "body": 12345, "more_body": False}  # malformed non-bytes body

    async def noop_send(msg):
        return None

    with pytest.raises(ValueError, match="host app error"):
        await middleware({"type": "http", "method": "GET", "path": "/crash", "headers": []}, weird_receive, noop_send)

    with pytest.raises(asyncio.CancelledError):
        await middleware({"type": "http", "method": "GET", "path": "/cancel", "headers": []}, weird_receive, noop_send)

    events = buf.drain_to(10)
    assert len(events) == 2
    assert events[0].response_status == 500
    assert events[1].response_status == 499


@pytest.mark.asyncio
async def test_lifespan_starts_and_stops_exporter_and_tracks_stats():
    class SpyExporter:
        def __init__(self):
            self.started = 0
            self.stopped = 0

        def ensure_started(self):
            self.started += 1

        async def stop(self):
            self.stopped += 1

    async def lifespan_app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    buf = TelemetryBuffer(capacity=64)
    spy = SpyExporter()
    middleware = ArgusASGIMiddleware(
        lifespan_app,
        buffer=buf,
        exporter=spy,
        enable_exporter=True,
        privacy=PrivacyPolicy.minimal(),
    )

    life_msgs = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    life_sent = []

    async def life_recv():
        return next(life_msgs)

    async def life_send(msg):
        life_sent.append(msg)

    await middleware({"type": "lifespan"}, life_recv, life_send)
    assert spy.started == 1
    assert spy.stopped == 1
    assert [m["type"] for m in life_sent] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]

    stats = middleware.get_stats()
    assert stats.requests_observed == 0


@pytest.mark.asyncio
async def test_extracts_nested_api_router_prefixed_route_templates():
    buf = TelemetryBuffer(capacity=64)
    leaf = APIRouter()

    @leaf.post("")
    async def create_user():
        return {"ok": True}

    @leaf.post("/login")
    async def login():
        return {"ok": True}

    @leaf.get("/{slug}")
    async def get_item(slug: str):
        return {"slug": slug}

    api = APIRouter()
    api.include_router(leaf, prefix="/users")

    app = FastAPI()
    app.include_router(api, prefix="/api")
    wrapped = ArgusASGIMiddleware(app, buffer=buf, enable_exporter=False)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        await client.post("/api/users")
        await client.post("/api/users/login")
        await client.get("/api/users/alice-123")

    events = buf.drain_to(10)
    assert [e.route_template for e in events] == [
        "/api/users",
        "/api/users/login",
        "/api/users/{slug}",
    ]


@pytest.mark.asyncio
async def test_preserves_path_for_non_404_when_inner_middleware_clones_scope():
    buf = TelemetryBuffer(capacity=64)
    inner = FastAPI()

    @inner.get("/real-endpoint")
    async def real_ep():
        return {"ok": True}

    class ScopeCloningInnerMiddleware:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope.get("type") == "http" and scope.get("path") == "/slash-redirect":
                await send({"type": "http.response.start", "status": 307, "headers": [(b"location", b"/real-endpoint")]})
                await send({"type": "http.response.body", "body": b""})
                return
            await self.app(dict(scope), receive, send)

    wrapped = ArgusASGIMiddleware(
        ScopeCloningInnerMiddleware(inner),
        buffer=buf,
        enable_exporter=False,
    )

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        r_ok = await client.get("/real-endpoint")
        r_redir = await client.get("/slash-redirect", follow_redirects=False)
        r_miss = await client.get("/missing/404-scan")

    assert r_ok.status_code == 200
    assert r_redir.status_code == 307
    assert r_miss.status_code == 404

    events = buf.drain_to(10)
    assert [e.route_template for e in events] == [
        "/real-endpoint",
        "/slash-redirect",
        "/_unmatched",
    ]


@pytest.mark.asyncio
async def test_skips_response_truncation_flag_for_large_openapi_meta_route():
    from argus_python.telemetry import MAX_PAYLOAD_BYTES

    buf = TelemetryBuffer(capacity=64)
    app = FastAPI(openapi_url=None)
    big_payload = {"pad": "x" * (MAX_PAYLOAD_BYTES + 2048)}

    @app.get("/openapi.json", include_in_schema=False)
    async def openapi_spec():
        return big_payload

    @app.get("/api/big")
    async def api_big():
        return big_payload

    wrapped = ArgusASGIMiddleware(app, buffer=buf, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        r_spec = await client.get("/openapi.json")
        r_api = await client.get("/api/big")

    assert r_spec.status_code == 200
    assert r_api.status_code == 200

    events = buf.drain_to(10)
    assert [e.route_template for e in events] == ["/openapi.json", "/api/big"]
    assert events[0].payload_truncated is False
    assert events[0].response_payload == b""
    assert events[1].payload_truncated is True


@pytest.mark.asyncio
async def test_in_flight_capture_reservation_prevents_concurrent_l2_overshoot():
    buf = TelemetryBuffer(capacity=64, max_bytes=2 * 1024 * 1024)
    hold_started = asyncio.Event()
    allow_finish = asyncio.Event()

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        if scope["path"] == "/slow-l2":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"x" * 1_500_000, "more_body": True})
            hold_started.set()
            await allow_finish.wait()
            await send({"type": "http.response.body", "body": b"y", "more_body": False})
        else:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"z" * 524_288, "more_body": False})

    wrapped = ArgusASGIMiddleware(app, buffer=buf, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        slow_task = asyncio.create_task(client.get("/slow-l2"))
        await asyncio.wait_for(hold_started.wait(), timeout=2.0)
        fast_res = await client.get("/concurrent-half-mb")
        allow_finish.set()
        slow_res = await slow_task

    assert slow_res.status_code == 200
    assert fast_res.status_code == 200
    events = {e.route_template: e for e in buf.drain_to(10)}
    assert len(events["/slow-l2"].response_payload) >= 1_500_000
    assert len(events["/concurrent-half-mb"].response_payload) == 262_144
    assert events["/concurrent-half-mb"].payload_truncated is True


@pytest.mark.asyncio
async def test_exclude_paths_bypasses_sensor_capture():
    from argus_python.config import SensorConfig

    buf = TelemetryBuffer(capacity=16)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

    wrapped = ArgusASGIMiddleware(
        app,
        config=SensorConfig(exclude_paths=frozenset({"/_internal/health"}), enable_exporter=False),
        buffer=buf,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        assert (await client.get("/_internal/health")).status_code == 200
        assert (await client.get("/api/orders")).status_code == 200

    events = buf.drain_to(10)
    assert [e.route_template for e in events] == ["/api/orders"]


@pytest.mark.asyncio
async def test_captures_query_string_and_websocket_sessions():
    buf = TelemetryBuffer(capacity=16)

    async def app(scope, receive, send):
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})
        elif scope["type"] == "websocket":
            msg = await receive()
            assert msg["type"] == "websocket.connect"
            await send({"type": "websocket.accept"})
            frame = await receive()
            await send({"type": "websocket.send", "text": '{"secret":"sk_live_' + '000000000000000000000005"}'})
            await send({"type": "websocket.close", "code": 1000})

    wrapped = ArgusASGIMiddleware(app, buffer=buf, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        dummy_key = "sk_live_" + "000000000000000000000006"
        res = await client.get(f"/search?api_key={dummy_key}")
        assert res.status_code == 200

    ws_in = iter(
        [
            {"type": "websocket.connect"},
            {"type": "websocket.receive", "text": '{"msg":"hello"}'},
            {"type": "websocket.disconnect", "code": 1000},
        ]
    )

    async def ws_recv():
        return next(ws_in)

    ws_sent = []

    async def ws_send(m):
        ws_sent.append(m)

    await wrapped(
        {
            "type": "websocket",
            "path": "/ws/chat",
            "query_string": b"token=abc",
            "headers": [],
        },
        ws_recv,
        ws_send,
    )

    events = buf.drain_to(10)
    assert len(events) == 2
    assert events[0].path == "/search"
    assert ("sk_live_" + "000000000000000000000006") not in str(events[0].to_wire_dict())
    assert "x-argus-query-alerts" in events[0].request_headers
    assert events[1].http_method == "WS"
    assert events[1].route_template == "/ws/chat"
    assert events[1].path == "/ws/chat"
    assert b"hello" in events[1].request_payload
    assert b"sk_live_" in events[1].response_payload
    assert wrapped._in_flight_capture_bytes == 0


@pytest.mark.asyncio
async def test_raw_asgi_path_normalization_prevents_cardinality_explosion():
    buf = TelemetryBuffer(capacity=128)

    async def raw_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}", "more_body": False})

    wrapped = ArgusASGIMiddleware(raw_app, buffer=buf, enable_exporter=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://test") as client:
        for i in range(10):
            await client.get(f"/raw/items/{i}")
        await client.get("/raw/users/550e8400-e29b-41d4-a716-446655440000")
        await client.get("/raw/tokens/0123456789abcdef0123456789abcdef")

    templates = {e.route_template for e in buf.drain_to(32)}
    assert templates == {"/raw/items/{id}", "/raw/users/{id}", "/raw/tokens/{id}"}
