import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from argus_python.buffer import TelemetryBuffer
from argus_python.middleware import ArgusASGIMiddleware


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
        return JSONResponse({"blob": "x" * 70_000})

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
    assert ev.principal_id == "usr_77"
    assert ev.roles == ("USER", "BUYER")
    assert ev.duration_nanos > 0
    assert b"CONFIRMED" in ev.response_payload
    assert ev.payload_truncated is False


@pytest.mark.asyncio
async def test_captures_post_request_payload():
    buf = TelemetryBuffer(capacity=64)
    app = _make_app(buf)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/v1/users/usr_12", json={"name": "Vansh", "role": "LEAD"})

    assert res.status_code == 201
    events = buf.drain_to(10)
    assert len(events) == 1
    ev = events[0]
    assert ev.http_method == "POST"
    assert ev.route_template == "/api/v1/users/{user_id}"
    assert b"Vansh" in ev.request_payload


@pytest.mark.asyncio
async def test_caps_payload_at_64kb_and_sets_truncated_flag():
    buf = TelemetryBuffer(capacity=64)
    app = _make_app(buf)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/oversized")

    assert res.status_code == 200
    events = buf.drain_to(10)
    assert len(events) == 1
    assert len(events[0].response_payload) == 65_536
    assert events[0].payload_truncated is True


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
