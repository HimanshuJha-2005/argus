"""Pure ASGI 3.0 Runtime Sensor middleware for FastAPI and Starlette."""

from __future__ import annotations

import time
from typing import Any, Awaitable, Callable

from argus_python.buffer import TelemetryBuffer
from argus_python.exporter import DEFAULT_COLLECTOR_URL, LoopbackExporter
from argus_python.telemetry import MAX_PAYLOAD_BYTES, TelemetryEvent

ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]]


def _decode_headers(raw_headers: list[tuple[bytes, bytes]] | None) -> dict[str, str]:
    if not raw_headers:
        return {}
    decoded: dict[str, str] = {}
    for key_bytes, val_bytes in raw_headers:
        key = key_bytes.decode("latin-1").lower()
        val = val_bytes.decode("latin-1")
        decoded[key] = val
    return decoded


def _extract_route_template(scope: dict[str, Any]) -> str:
    route = scope.get("route")
    if route is not None:
        template = getattr(route, "path", None) or getattr(route, "path_format", None)
        if isinstance(template, str) and template:
            return template
    return str(scope.get("path") or "/unknown")


def _extract_auth_context(scope: dict[str, Any], req_headers: dict[str, str]) -> tuple[str, tuple[str, ...]]:
    user = scope.get("user")
    principal_id = ""
    roles: tuple[str, ...] = ()

    if user is not None:
        for attr in ("username", "id", "sub", "display_name"):
            val = getattr(user, attr, None)
            if val:
                principal_id = str(val)
                break

    auth = scope.get("auth")
    if auth is not None:
        scopes = getattr(auth, "scopes", None)
        if scopes:
            roles = tuple(str(s) for s in scopes)

    if not principal_id and "x-principal-id" in req_headers:
        principal_id = req_headers["x-principal-id"]
    if not roles and "x-principal-roles" in req_headers:
        roles = tuple(r.strip() for r in req_headers["x-principal-roles"].split(",") if r.strip())

    return principal_id, roles


class ArgusASGIMiddleware:
    """In-process ASGI Runtime Sensor observing endpoints, route templates, and payloads."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        buffer: TelemetryBuffer[TelemetryEvent] | None = None,
        exporter: LoopbackExporter | None = None,
        collector_url: str = DEFAULT_COLLECTOR_URL,
        service_name: str = "argus-python-service",
        enable_exporter: bool = True,
    ) -> None:
        self.app = app
        self.buffer = buffer or TelemetryBuffer()
        self._enable_exporter = enable_exporter
        self.exporter = exporter or LoopbackExporter(
            self.buffer,
            collector_url=collector_url,
            service_name=service_name,
        )

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if self._enable_exporter:
            try:
                self.exporter.ensure_started()
            except Exception:
                pass

        start_ns = time.perf_counter_ns()
        req_chunks = bytearray()
        resp_chunks = bytearray()
        truncated = False
        status_code = 500
        resp_headers_raw: list[tuple[bytes, bytes]] = []

        async def wrapped_receive() -> dict[str, Any]:
            nonlocal truncated
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body") or b""
                if body:
                    remaining = MAX_PAYLOAD_BYTES - len(req_chunks)
                    if remaining > 0:
                        req_chunks.extend(body[:remaining])
                    if len(body) > remaining:
                        truncated = True
            return message

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal status_code, resp_headers_raw, truncated
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                status_code = int(message.get("status", 200))
                resp_headers_raw = list(message.get("headers") or [])
            elif msg_type == "http.response.body":
                body = message.get("body") or b""
                if body:
                    remaining = MAX_PAYLOAD_BYTES - len(resp_chunks)
                    if remaining > 0:
                        resp_chunks.extend(body[:remaining])
                    if len(body) > remaining:
                        truncated = True
            await send(message)

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        finally:
            try:
                duration_ns = time.perf_counter_ns() - start_ns
                req_headers = _decode_headers(scope.get("headers"))
                resp_headers = _decode_headers(resp_headers_raw)
                principal_id, roles = _extract_auth_context(scope, req_headers)

                event = TelemetryEvent.create(
                    http_method=str(scope.get("method") or "GET"),
                    route_template=_extract_route_template(scope),
                    path=str(scope.get("path") or "/unknown"),
                    response_status=status_code,
                    duration_nanos=duration_ns,
                    principal_id=principal_id,
                    roles=roles,
                    request_headers=req_headers,
                    response_headers=resp_headers,
                    request_payload=bytes(req_chunks),
                    response_payload=bytes(resp_chunks),
                )
                if truncated and not event.payload_truncated:
                    event = TelemetryEvent(
                        event_id=event.event_id,
                        timestamp_epoch_ms=event.timestamp_epoch_ms,
                        duration_nanos=event.duration_nanos,
                        http_method=event.http_method,
                        route_template=event.route_template,
                        path=event.path,
                        response_status=event.response_status,
                        principal_id=event.principal_id,
                        roles=event.roles,
                        request_headers=event.request_headers,
                        response_headers=event.response_headers,
                        request_payload=event.request_payload,
                        response_payload=event.response_payload,
                        payload_truncated=True,
                    )
                self.buffer.offer(event)
            except Exception:
                # Silent Failure Invariant: never break host requests
                pass
