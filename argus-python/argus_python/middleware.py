"""Pure ASGI 3.0 Runtime Sensor middleware for FastAPI, Starlette, and raw ASGI apps."""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import unquote_plus

from argus_python.buffer import TelemetryBuffer
from argus_python.config import DEFAULT_COLLECTOR_URL, FRAMEWORK_DOC_PATHS, SensorConfig
from argus_python.exporter import CircuitBreaker, LoopbackExporter
from argus_python.privacy import (
    PrivacyPolicy,
    mask_principal_id,
    should_skip_body,
)
from argus_python.scanners.inspector import PayloadInspector
from argus_python.scanners.models import InspectionPolicy
from argus_python.telemetry import MAX_PAYLOAD_BYTES, TelemetryEvent

ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]]
_FALLBACK_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_FALLBACK_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_FALLBACK_NUM_RE = re.compile(r"^\d+$")


def _normalize_fallback_path(raw_path: str) -> str:
    if not raw_path or raw_path == "/":
        return raw_path or "/_unmatched"
    parts = raw_path.split("/")
    normalized = [
        "{id}"
        if (_FALLBACK_NUM_RE.match(seg) or _FALLBACK_UUID_RE.match(seg) or _FALLBACK_HEX_RE.match(seg))
        else seg
        for seg in parts
    ]
    return "/".join(normalized) or "/_unmatched"
_QUERY_INSPECTOR = PayloadInspector(
    InspectionPolicy(scan_secrets=True, scan_pii=True, scan_entropy=False, infer_schema=False)
)


@dataclass(frozen=True, slots=True)
class SensorStats:
    """Point-in-time operational snapshot of the Python Runtime Sensor."""

    requests_observed: int
    active_requests: int
    events_enqueued: int
    events_dropped_buffer: int
    sensor_errors_suppressed: int
    lifespan_started: bool
    lifespan_stopped: bool
    buffer_size: int
    buffer_capacity: int
    buffer_dropped_total: int


def _attach_query_findings_header(scope: dict[str, Any], req_headers: dict[str, str]) -> dict[str, str]:
    raw_qs = scope.get("query_string")
    if not raw_qs:
        return req_headers
    qs = raw_qs.decode("latin-1", errors="replace") if isinstance(raw_qs, (bytes, bytearray, memoryview)) else str(raw_qs)
    if not qs:
        return req_headers
    report = _QUERY_INSPECTOR.inspect(unquote_plus(qs))
    if not report.findings:
        return req_headers
    updated = dict(req_headers)
    updated["x-argus-query-alerts"] = json.dumps(
        [
            {
                "category": f.category.value,
                "severity": f.severity.value,
                "description": f.description,
                "matched_sample": f.matched_sample,
            }
            for f in report.findings
        ],
        separators=(",", ":"),
    )
    return updated


def _extract_route_template(scope: dict[str, Any], *, status_code: int = 200) -> str:
    raw_path = str(scope.get("path") or "/unknown")
    template: str | None = None

    # FastAPI >= 0.165 nested APIRouters store the full prefixed template on
    # scope["fastapi"]["effective_route_context"] while scope["route"] keeps the local leaf path.
    fastapi_ctx = scope.get("fastapi")
    if isinstance(fastapi_ctx, dict):
        eff = fastapi_ctx.get("effective_route_context")
        if eff is not None:
            eff_tpl = getattr(eff, "path_format", None) or getattr(eff, "path", None)
            if isinstance(eff_tpl, str) and eff_tpl:
                template = eff_tpl

    route = scope.get("route")
    if template is None and route is not None:
        # Prefer OpenAPI-normalized path_format (strips type converters and includes Mount {path})
        route_tpl = getattr(route, "path_format", None) or getattr(route, "path", None)
        if isinstance(route_tpl, str) and route_tpl:
            template = route_tpl

    if template is not None:
        root_path = scope.get("root_path")
        is_mount_route = route is not None and (
            hasattr(route, "routes")
            or (getattr(route, "app", None) is not None and getattr(route, "app", None) is scope.get("endpoint"))
        )
        if (
            not is_mount_route
            and isinstance(root_path, str)
            and root_path
            and raw_path.startswith(root_path)
            and (raw_path == root_path or raw_path[len(root_path) : len(root_path) + 1] == "/")
        ):
            base = root_path.rstrip("/")
            return f"{base}{template}"
        return template
    if status_code == 404:
        return "/_unmatched"
    return _normalize_fallback_path(raw_path)


def _extract_auth_context(scope: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    user = scope.get("user")
    principal_id = ""
    roles: tuple[str, ...] = ()

    if user is not None:
        if getattr(user, "is_authenticated", None) is False:
            return "", ()
        for attr in ("username", "id", "sub", "display_name"):
            val = getattr(user, attr, None)
            if val:
                principal_id = str(val)
                break

    auth = scope.get("auth")
    if auth is not None:
        scopes = getattr(auth, "scopes", None)
        if scopes:
            roles = tuple(str(s) for s in scopes if s is not None and str(s).strip())

    return principal_id, roles


def _append_payload_chunk(
    single: bytes,
    buf: bytearray | None,
    body: bytes | bytearray | memoryview,
    max_bytes: int,
) -> tuple[bytes, bytearray | None, bool]:
    """Bounds captured body bytes to max_bytes while avoiding bytearray overhead for single-chunk bodies."""
    if buf is None:
        if not single:
            if len(body) <= max_bytes:
                return (body if type(body) is bytes else bytes(body)), None, False
            sliced = body[:max_bytes] if type(body) is bytes else memoryview(body)[:max_bytes]
            return bytes(sliced), None, True
        if len(single) >= max_bytes:
            return single, None, True
        buf = bytearray(single)
        single = b""
    remaining = max_bytes - len(buf)
    if remaining <= 0:
        return single, buf, True
    if len(body) <= remaining:
        buf.extend(body)
        return single, buf, False
    sliced = body[:remaining] if type(body) is bytes else memoryview(body)[:remaining]
    buf.extend(sliced)
    return single, buf, True


class ArgusASGIMiddleware:
    """In-process ASGI 3.0 Runtime Sensor observing endpoints, route templates, and payloads."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        config: SensorConfig | None = None,
        buffer: TelemetryBuffer[TelemetryEvent] | None = None,
        exporter: Any | None = None,
        collector_url: str = DEFAULT_COLLECTOR_URL,
        service_name: str = "argus-python-service",
        enable_exporter: bool | None = None,
        privacy: PrivacyPolicy | None = None,
    ) -> None:
        self.app = app
        self.config = config or SensorConfig(
            service_name=service_name,
            collector_url=collector_url,
            enable_exporter=True if enable_exporter is None else enable_exporter,
            privacy=privacy or PrivacyPolicy.standard(),
        )
        if config is not None:
            resolved_enable = config.enable_exporter if enable_exporter is None else enable_exporter
            resolved_privacy = privacy if privacy is not None else config.privacy
        else:
            resolved_enable = True if enable_exporter is None else enable_exporter
            resolved_privacy = privacy or self.config.privacy

        self._privacy = resolved_privacy
        self._exclude_paths = frozenset(self.config.exclude_paths)
        self._max_payload_bytes = min(self.config.max_payload_bytes, MAX_PAYLOAD_BYTES)
        self._l1_payload_bytes = min(self._max_payload_bytes, self.config.l1_payload_bytes)
        self._enable_exporter = resolved_enable
        self.buffer = buffer or TelemetryBuffer(
            capacity=self.config.buffer_capacity,
            max_bytes=self.config.max_buffer_bytes,
        )
        self.exporter = exporter or LoopbackExporter(
            self.buffer,
            collector_url=self.config.collector_url,
            uds_path=self.config.uds_path,
            service_name=self.config.service_name,
            batch_size=self.config.batch_size,
            circuit_breaker=CircuitBreaker(self.config.failure_threshold, self.config.cooldown_seconds),
            flush_interval_seconds=self.config.flush_interval_seconds,
            request_timeout_seconds=self.config.request_timeout_seconds,
            allow_remote_collector=self.config.allow_remote_collector,
            collector_token=self.config.collector_token,
        )

        self._requests_observed = 0
        self._active_requests = 0
        self._events_enqueued = 0
        self._events_dropped_buffer = 0
        self._sensor_errors_suppressed = 0
        self._lifespan_started = False
        self._lifespan_stopped = False
        self._in_flight_capture_bytes = 0

    def _active_capture_limit(self) -> int:
        if self.buffer.is_under_byte_pressure(extra_bytes=self._in_flight_capture_bytes):
            return self._l1_payload_bytes
        return self._max_payload_bytes

    def get_stats(self) -> SensorStats:
        """Returns a point-in-time operational snapshot of the Runtime Sensor."""
        return SensorStats(
            requests_observed=self._requests_observed,
            active_requests=self._active_requests,
            events_enqueued=self._events_enqueued,
            events_dropped_buffer=self._events_dropped_buffer,
            sensor_errors_suppressed=self._sensor_errors_suppressed,
            lifespan_started=self._lifespan_started,
            lifespan_stopped=self._lifespan_stopped,
            buffer_size=self.buffer.size(),
            buffer_capacity=self.buffer.capacity,
            buffer_dropped_total=self.buffer.dropped_events_total,
        )

    def health(self) -> dict[str, Any]:
        """Returns a JSON-serializable sensor health summary."""
        stats = self.get_stats()
        exporter_health = (
            self.exporter.get_stats() if hasattr(self.exporter, "get_stats") else None
        )
        return {
            "status": "ok",
            "service": self.config.service_name,
            "requests_observed": stats.requests_observed,
            "active_requests": stats.active_requests,
            "events_enqueued": stats.events_enqueued,
            "events_dropped_buffer": stats.events_dropped_buffer,
            "sensor_errors_suppressed": stats.sensor_errors_suppressed,
            "lifespan_started": stats.lifespan_started,
            "lifespan_stopped": stats.lifespan_stopped,
            "buffer": {
                "size": stats.buffer_size,
                "capacity": stats.buffer_capacity,
                "dropped_events_total": stats.buffer_dropped_total,
            },
            "exporter": asdict(exporter_health) if is_dataclass(exporter_health) else exporter_health,
        }

    async def startup(self) -> None:
        if self._enable_exporter:
            try:
                self.exporter.ensure_started()
                self._lifespan_started = True
                self._lifespan_stopped = False
            except Exception:
                self._sensor_errors_suppressed += 1

    async def shutdown(self) -> None:
        if self._enable_exporter:
            try:
                await self.exporter.stop()
                self._lifespan_stopped = True
            except Exception:
                self._sensor_errors_suppressed += 1

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._handle_lifespan(scope, receive, send)
            return
        if scope_type == "websocket":
            if self._exclude_paths and scope.get("path") in self._exclude_paths:
                await self.app(scope, receive, send)
                return
            await self._handle_websocket(scope, receive, send)
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return
        if self._exclude_paths and scope.get("path") in self._exclude_paths:
            await self.app(scope, receive, send)
            return

        if self._enable_exporter:
            try:
                self.exporter.ensure_started()
            except Exception:
                self._sensor_errors_suppressed += 1

        self._requests_observed += 1
        self._active_requests += 1
        start_ns = time.perf_counter_ns()

        raw_req_headers = scope.get("headers")
        # ASGI permits single-use iterables. Preserve them for downstream consumers.
        if raw_req_headers is not None and not isinstance(raw_req_headers, (list, tuple, dict)):
            raw_req_headers = list(raw_req_headers)
            scope = {**scope, "headers": raw_req_headers}
        capture_req = self._privacy.capture_request_body and not (
            self._privacy.skip_binary_bodies and should_skip_body(raw_req_headers)
        )
        is_framework_doc = (
            str(scope.get("method") or "GET").upper() == "GET"
            and str(scope.get("path") or "") in FRAMEWORK_DOC_PATHS
        )
        capture_resp_allowed = self._privacy.capture_response_body and not is_framework_doc
        capture_resp = capture_resp_allowed

        req_single = b""
        req_chunks: bytearray | None = None
        resp_single = b""
        resp_chunks: bytearray | None = None
        truncated = False
        status_code = 500
        response_started = False
        saw_disconnect = False
        resp_headers_raw: Any = ()
        l1_bytes = self._l1_payload_bytes
        max_bytes = self._active_capture_limit()
        reserved_bytes = 0
        captured_max_bytes = 0

        def _track_delta(prev_len: int, single: bytes, chunks: bytearray | None) -> None:
            nonlocal reserved_bytes
            new_len = len(chunks) if chunks is not None else len(single)
            delta = new_len - prev_len
            if delta > 0:
                self._in_flight_capture_bytes += delta
                reserved_bytes += delta

        def _chunk_limit(cur_len: int) -> int:
            nonlocal max_bytes
            if cur_len >= l1_bytes:
                max_bytes = min(max_bytes, self._active_capture_limit())
            return max(cur_len, max_bytes)

        async def wrapped_receive() -> dict[str, Any]:
            nonlocal truncated, saw_disconnect, req_single, req_chunks, captured_max_bytes
            message = await receive()
            try:
                if type(message) is dict:
                    msg_type = message.get("type")
                    if msg_type == "http.disconnect":
                        saw_disconnect = True
                    elif capture_req and msg_type == "http.request":
                        body = message.get("body")
                        if body and isinstance(body, (bytes, bytearray, memoryview)):
                            cur_len = len(req_chunks) if req_chunks is not None else len(req_single)
                            limit = _chunk_limit(cur_len)
                            captured_max_bytes = max(captured_max_bytes, limit)
                            req_single, req_chunks, req_trunc = _append_payload_chunk(
                                req_single, req_chunks, body, limit
                            )
                            _track_delta(cur_len, req_single, req_chunks)
                            if req_trunc:
                                truncated = True
            except Exception:
                self._sensor_errors_suppressed += 1
            return message

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal status_code, resp_headers_raw, truncated, response_started, capture_resp, resp_single, resp_chunks, captured_max_bytes
            try:
                if type(message) is dict:
                    msg_type = message.get("type")
                    if msg_type == "http.response.start":
                        response_started = True
                        status_code = int(message.get("status", 200))
                        resp_headers_raw = message.get("headers") or ()
                        if not isinstance(resp_headers_raw, (list, tuple, dict)):
                            resp_headers_raw = list(resp_headers_raw)
                            message = {**message, "headers": resp_headers_raw}
                        if capture_resp_allowed and self._privacy.skip_binary_bodies and should_skip_body(resp_headers_raw):
                            capture_resp = False
                    elif capture_resp and msg_type == "http.response.body":
                        body = message.get("body")
                        if body and isinstance(body, (bytes, bytearray, memoryview)):
                            cur_len = len(resp_chunks) if resp_chunks is not None else len(resp_single)
                            limit = _chunk_limit(cur_len)
                            captured_max_bytes = max(captured_max_bytes, limit)
                            resp_single, resp_chunks, resp_trunc = _append_payload_chunk(
                                resp_single, resp_chunks, body, limit
                            )
                            _track_delta(cur_len, resp_single, resp_chunks)
                            if resp_trunc:
                                truncated = True
            except Exception:
                self._sensor_errors_suppressed += 1
            await send(message)

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        except BaseException as exc:
            if not response_started and (isinstance(exc, asyncio.CancelledError) or saw_disconnect):
                status_code = 499
            raise
        finally:
            self._active_requests = max(0, self._active_requests - 1)
            if reserved_bytes > 0:
                self._in_flight_capture_bytes = max(0, self._in_flight_capture_bytes - reserved_bytes)
            try:
                duration_ns = time.perf_counter_ns() - start_ns
                raw_req_hdrs = scope.get("headers")
                principal_id, roles = _extract_auth_context(scope)
                trust_headers = self.config.trust_identity_headers
                req_headers, hdr_principal, hdr_roles = self._privacy.sanitize_request_with_auth(
                    raw_req_hdrs,
                    need_principal=trust_headers and not principal_id,
                    need_roles=trust_headers and not roles,
                )
                if not principal_id and trust_headers:
                    principal_id = hdr_principal
                if not roles and trust_headers:
                    roles = hdr_roles
                resp_headers = self._privacy.sanitize_headers(resp_headers_raw)
                if self._privacy.mask_principal and principal_id:
                    principal_id = mask_principal_id(
                        principal_id,
                        key=self._privacy.pseudonym_key,
                    )

                req_headers = _attach_query_findings_header(scope, req_headers)
                route_template = _extract_route_template(scope, status_code=status_code)
                literal_path = (
                    str(scope.get("path") or "/unknown")
                    if self._privacy.capture_literal_path
                    else route_template
                )
                event = TelemetryEvent.create(
                    http_method=str(scope.get("method") or "GET"),
                    route_template=route_template,
                    path=literal_path,
                    response_status=status_code,
                    duration_nanos=duration_ns,
                    principal_id=principal_id,
                    roles=roles,
                    request_headers=req_headers,
                    response_headers=resp_headers,
                    request_payload=(bytes(req_chunks) if req_chunks is not None else req_single) if capture_req else b"",
                    response_payload=(bytes(resp_chunks) if resp_chunks is not None else resp_single) if capture_resp else b"",
                    payload_truncated=truncated,
                    max_payload_bytes=max(max_bytes, captured_max_bytes),
                )
                if self.buffer.offer(event):
                    self._events_enqueued += 1
                else:
                    self._events_dropped_buffer += 1
            except Exception:
                # Silent Failure Invariant: never break host requests
                self._sensor_errors_suppressed += 1

    async def _handle_websocket(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        if self._enable_exporter:
            try:
                self.exporter.ensure_started()
            except Exception:
                self._sensor_errors_suppressed += 1

        self._requests_observed += 1
        self._active_requests += 1
        start_ns = time.perf_counter_ns()

        raw_req_headers = scope.get("headers")
        if raw_req_headers is not None and not isinstance(raw_req_headers, (list, tuple, dict)):
            raw_req_headers = list(raw_req_headers)
            scope = {**scope, "headers": raw_req_headers}

        req_single = b""
        req_chunks: bytearray | None = None
        resp_single = b""
        resp_chunks: bytearray | None = None
        truncated = False
        status_code = 101
        l1_bytes = self._l1_payload_bytes
        max_bytes = self._active_capture_limit()
        reserved_bytes = 0
        captured_max_bytes = 0

        def _track_delta(prev_len: int, single: bytes, chunks: bytearray | None) -> None:
            nonlocal reserved_bytes
            new_len = len(chunks) if chunks is not None else len(single)
            delta = new_len - prev_len
            if delta > 0:
                self._in_flight_capture_bytes += delta
                reserved_bytes += delta

        def _chunk_limit(cur_len: int) -> int:
            nonlocal max_bytes
            if cur_len >= l1_bytes:
                max_bytes = min(max_bytes, self._active_capture_limit())
            return max(cur_len, max_bytes)

        def _extract_ws_bytes(message: dict[str, Any]) -> bytes | None:
            raw_bytes = message.get("bytes")
            if isinstance(raw_bytes, (bytes, bytearray, memoryview)) and raw_bytes:
                return bytes(raw_bytes)
            raw_text = message.get("text")
            if isinstance(raw_text, str) and raw_text:
                return raw_text.encode("utf-8", errors="replace")
            return None

        async def wrapped_ws_receive() -> dict[str, Any]:
            nonlocal truncated, req_single, req_chunks, captured_max_bytes
            message = await receive()
            try:
                if type(message) is dict and message.get("type") == "websocket.receive":
                    body = _extract_ws_bytes(message)
                    if body and self._privacy.capture_request_body:
                        cur_len = len(req_chunks) if req_chunks is not None else len(req_single)
                        limit = _chunk_limit(cur_len)
                        captured_max_bytes = max(captured_max_bytes, limit)
                        req_single, req_chunks, req_trunc = _append_payload_chunk(
                            req_single, req_chunks, body, limit
                        )
                        _track_delta(cur_len, req_single, req_chunks)
                        if req_trunc:
                            truncated = True
            except Exception:
                self._sensor_errors_suppressed += 1
            return message

        async def wrapped_ws_send(message: dict[str, Any]) -> None:
            nonlocal status_code, truncated, resp_single, resp_chunks, captured_max_bytes
            try:
                if type(message) is dict:
                    msg_type = message.get("type")
                    if msg_type == "websocket.close":
                        code = message.get("code")
                        if isinstance(code, int) and code > 0:
                            status_code = code
                    elif msg_type == "websocket.send":
                        body = _extract_ws_bytes(message)
                        if body and self._privacy.capture_response_body:
                            cur_len = len(resp_chunks) if resp_chunks is not None else len(resp_single)
                            limit = _chunk_limit(cur_len)
                            captured_max_bytes = max(captured_max_bytes, limit)
                            resp_single, resp_chunks, resp_trunc = _append_payload_chunk(
                                resp_single, resp_chunks, body, limit
                            )
                            _track_delta(cur_len, resp_single, resp_chunks)
                            if resp_trunc:
                                truncated = True
            except Exception:
                self._sensor_errors_suppressed += 1
            await send(message)

        try:
            await self.app(scope, wrapped_ws_receive, wrapped_ws_send)
        except BaseException:
            status_code = 500
            raise
        finally:
            self._active_requests = max(0, self._active_requests - 1)
            if reserved_bytes > 0:
                self._in_flight_capture_bytes = max(0, self._in_flight_capture_bytes - reserved_bytes)
            try:
                duration_ns = time.perf_counter_ns() - start_ns
                principal_id, roles = _extract_auth_context(scope)
                trust_headers = self.config.trust_identity_headers
                req_headers, hdr_principal, hdr_roles = self._privacy.sanitize_request_with_auth(
                    raw_req_headers,
                    need_principal=trust_headers and not principal_id,
                    need_roles=trust_headers and not roles,
                )
                if not principal_id and trust_headers:
                    principal_id = hdr_principal
                if not roles and trust_headers:
                    roles = hdr_roles
                if self._privacy.mask_principal and principal_id:
                    principal_id = mask_principal_id(principal_id, key=self._privacy.pseudonym_key)

                req_headers = _attach_query_findings_header(scope, req_headers)
                route_template = _extract_route_template(scope, status_code=status_code)
                literal_path = (
                    str(scope.get("path") or "/unknown")
                    if self._privacy.capture_literal_path
                    else route_template
                )
                event = TelemetryEvent.create(
                    http_method="WS",
                    route_template=route_template,
                    path=literal_path,
                    response_status=status_code,
                    duration_nanos=duration_ns,
                    principal_id=principal_id,
                    roles=roles,
                    request_headers=req_headers,
                    response_headers={},
                    request_payload=(bytes(req_chunks) if req_chunks is not None else req_single),
                    response_payload=(bytes(resp_chunks) if resp_chunks is not None else resp_single),
                    payload_truncated=truncated,
                    max_payload_bytes=max(max_bytes, captured_max_bytes),
                )
                if self.buffer.offer(event):
                    self._events_enqueued += 1
                else:
                    self._events_dropped_buffer += 1
            except Exception:
                self._sensor_errors_suppressed += 1

    async def _handle_lifespan(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        saw_shutdown = False

        async def wrapped_life_receive() -> dict[str, Any]:
            nonlocal saw_shutdown
            msg = await receive()
            try:
                if isinstance(msg, dict):
                    msg_type = msg.get("type")
                    if msg_type == "lifespan.startup":
                        await self.startup()
                    elif msg_type == "lifespan.shutdown":
                        saw_shutdown = True
            except Exception:
                self._sensor_errors_suppressed += 1
            return msg

        try:
            await self.app(scope, wrapped_life_receive, send)
        finally:
            if saw_shutdown or self._lifespan_started:
                await self.shutdown()
