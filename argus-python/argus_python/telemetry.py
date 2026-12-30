"""Canonical TelemetryEvent wire record conforming to docs/spec/0002-python-runtime-sensor.md."""

from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

L1_PAYLOAD_BYTES = 256 * 1024
L2_PAYLOAD_BYTES = 2 * 1024 * 1024
MAX_PAYLOAD_BYTES = L2_PAYLOAD_BYTES
_STANDARD_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})


def _coerce_bytes(payload: bytes | bytearray | memoryview | str | None) -> bytes:
    if payload is None:
        return b""
    if type(payload) is bytes:
        return payload
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8", errors="replace")
    raise TypeError(f"Unsupported payload type: {type(payload).__name__}")


def truncate_payload(
    payload: bytes | bytearray | memoryview | str | None,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> tuple[bytes, bool]:
    """Caps a payload at max_bytes (default 2 MB L2 ceiling) without raising or blocking."""
    if max_bytes < 0 or max_bytes > MAX_PAYLOAD_BYTES:
        raise ValueError(f"max_bytes must be between 0 and {MAX_PAYLOAD_BYTES}: {max_bytes}")
    raw = payload if type(payload) is bytes else _coerce_bytes(payload)
    if not raw:
        return b"", False
    if len(raw) > max_bytes:
        return raw[:max_bytes], True
    return raw, False


def _normalize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k): str(v) for k, v in headers.items()}


def _normalize_roles(roles: Iterable[str] | None) -> tuple[str, ...]:
    if not roles:
        return ()
    cleaned: list[str] = []
    seen: set[str] = set()
    for role in roles:
        if role is None:
            continue
        text = str(role).strip()
        if text and text not in seen:
            seen.add(text)
            cleaned.append(text)
    return tuple(cleaned)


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
        roles: Iterable[str] | None = (),
        request_headers: Mapping[str, str] | None = None,
        response_headers: Mapping[str, str] | None = None,
        request_payload: bytes | bytearray | memoryview | str | None = None,
        response_payload: bytes | bytearray | memoryview | str | None = None,
        payload_truncated: bool = False,
        max_payload_bytes: int = MAX_PAYLOAD_BYTES,
        event_id: str | None = None,
        timestamp_epoch_ms: int | None = None,
    ) -> "TelemetryEvent":
        req_bytes, req_trunc = truncate_payload(request_payload, max_bytes=max_payload_bytes)
        resp_bytes, resp_trunc = truncate_payload(response_payload, max_bytes=max_payload_bytes)
        if type(http_method) is str and http_method in _STANDARD_METHODS:
            normalized_method = http_method
        else:
            normalized_method = (str(http_method).strip().upper() if http_method else "") or "UNKNOWN"
        normalized_path = path if (type(path) is str and path and path[0] != " " and path[-1] != " ") else ((str(path).strip() if path else "") or "/unknown")
        normalized_template = (
            route_template
            if (type(route_template) is str and route_template and route_template[0] != " " and route_template[-1] != " ")
            else ((str(route_template).strip() if route_template else "") or normalized_path)
        )
        ts_ms = (
            int(timestamp_epoch_ms)
            if timestamp_epoch_ms is not None
            else (time.time_ns() // 1_000_000)
        )
        return cls(
            event_id=str(event_id) if event_id else str(uuid.uuid4()),
            timestamp_epoch_ms=ts_ms,
            duration_nanos=duration_nanos if (type(duration_nanos) is int and duration_nanos >= 0) else max(0, int(duration_nanos)),
            http_method=normalized_method,
            route_template=normalized_template,
            path=normalized_path,
            response_status=response_status if type(response_status) is int else int(response_status),
            principal_id=principal_id if type(principal_id) is str else (str(principal_id) if principal_id else ""),
            roles=() if roles == () else _normalize_roles(roles),
            request_headers=_normalize_headers(request_headers),
            response_headers=_normalize_headers(response_headers),
            request_payload=req_bytes,
            response_payload=resp_bytes,
            payload_truncated=bool(payload_truncated or req_trunc or resp_trunc),
        )

    @property
    def payload_bytes_total(self) -> int:
        return len(self.request_payload) + len(self.response_payload)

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
            "request_payload": base64.b64encode(self.request_payload).decode("ascii") if self.request_payload else "",
            "response_payload": base64.b64encode(self.response_payload).decode("ascii") if self.response_payload else "",
            "payload_truncated": self.payload_truncated,
        }

    def to_json(self) -> str:
        """Deterministic compact UTF-8 JSON representation of the canonical wire record."""
        return json.dumps(
            self.to_wire_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    @classmethod
    def from_wire_dict(cls, raw: Mapping[str, Any]) -> "TelemetryEvent":
        """Deserializes a canonical 14-field wire dictionary back into a TelemetryEvent."""
        req_payload = _decode_wire_payload(raw.get("request_payload"))
        resp_payload = _decode_wire_payload(raw.get("response_payload"))
        return cls.create(
            event_id=str(raw.get("event_id") or ""),
            timestamp_epoch_ms=int(raw.get("timestamp_epoch_ms") or 0),
            duration_nanos=int(raw.get("duration_nanos") or 0),
            http_method=str(raw.get("http_method") or "UNKNOWN"),
            route_template=str(raw.get("route_template") or ""),
            path=str(raw.get("path") or "/unknown"),
            response_status=int(raw.get("response_status") or 0),
            principal_id=str(raw.get("principal_id") or ""),
            roles=raw.get("roles") or (),
            request_headers=raw.get("request_headers") or {},
            response_headers=raw.get("response_headers") or {},
            request_payload=req_payload,
            response_payload=resp_payload,
            payload_truncated=bool(raw.get("payload_truncated", False)),
        )


def _decode_wire_payload(value: Any, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    if value is None or value == "":
        return b""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[: max_bytes + 1])
    if isinstance(value, str):
        max_b64_chars = ((max_bytes + 3) // 3) * 4 + 4
        bounded = value[:max_b64_chars]
        try:
            decoded = base64.b64decode(bounded.encode("ascii"), validate=True)
            return decoded[: max_bytes + 1]
        except Exception:
            return bounded.encode("utf-8", errors="replace")[: max_bytes + 1]
    raise TypeError(f"Unsupported wire payload type: {type(value).__name__}")
