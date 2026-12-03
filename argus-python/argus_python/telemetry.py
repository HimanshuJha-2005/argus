"""Canonical TelemetryEvent wire record conforming to docs/spec/0002-python-runtime-sensor.md."""

from __future__ import annotations

import base64
import time
import uuid
from dataclasses import dataclass, field

MAX_PAYLOAD_BYTES = 65_536


def truncate_payload(payload: bytes | None) -> tuple[bytes, bool]:
    """Caps a payload at 64 KB without raising or blocking."""
    if not payload:
        return b"", False
    if len(payload) > MAX_PAYLOAD_BYTES:
        return payload[:MAX_PAYLOAD_BYTES], True
    return payload, False


@dataclass(frozen=True, slots=True)
class TelemetryEvent:
    """Structured record emitted by a Runtime Sensor to the local Collector."""

    event_id: str
    timestamp_epoch_ms: int
    duration_nanos: int
    http_method: str
    route_template: str
    path: str
    response_status: int
    principal_id: str = ""
    roles: tuple[str, ...] = ()
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    request_payload: bytes = b""
    response_payload: bytes = b""
    payload_truncated: bool = False

    @classmethod
    def create(
        cls,
        *,
        http_method: str,
        route_template: str,
        path: str,
        response_status: int,
        duration_nanos: int,
        principal_id: str = "",
        roles: list[str] | tuple[str, ...] = (),
        request_headers: dict[str, str] | None = None,
        response_headers: dict[str, str] | None = None,
        request_payload: bytes | None = None,
        response_payload: bytes | None = None,
    ) -> "TelemetryEvent":
        req_bytes, req_trunc = truncate_payload(request_payload)
        resp_bytes, resp_trunc = truncate_payload(response_payload)
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp_epoch_ms=int(time.time() * 1000),
            duration_nanos=max(0, int(duration_nanos)),
            http_method=http_method or "UNKNOWN",
            route_template=route_template or path or "/unknown",
            path=path or "/unknown",
            response_status=int(response_status),
            principal_id=principal_id or "",
            roles=tuple(roles),
            request_headers=dict(request_headers or {}),
            response_headers=dict(response_headers or {}),
            request_payload=req_bytes,
            response_payload=resp_bytes,
            payload_truncated=req_trunc or resp_trunc,
        )

    def to_wire_dict(self) -> dict[str, object]:
        """Serializes the TelemetryEvent into the canonical 14-field JSON wire format."""
        return {
            "event_id": self.event_id,
            "timestamp_epoch_ms": self.timestamp_epoch_ms,
            "duration_nanos": self.duration_nanos,
            "http_method": self.http_method,
            "route_template": self.route_template,
            "path": self.path,
            "response_status": self.response_status,
            "principal_id": self.principal_id,
            "roles": list(self.roles),
            "request_headers": dict(self.request_headers),
            "response_headers": dict(self.response_headers),
            "request_payload": base64.b64encode(self.request_payload).decode("ascii"),
            "response_payload": base64.b64encode(self.response_payload).decode("ascii"),
            "payload_truncated": self.payload_truncated,
        }
