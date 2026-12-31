"""Local-first privacy policy, header redaction, and safe value masking utilities."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Iterable, Literal

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-secret-key",
        "x-amz-security-token",
        "x-csrf-token",
        "x-xsrf-token",
        "www-authenticate",
        "proxy-authenticate",
        "x-session-token",
    }
)

_SENSITIVE_HEADER_MARKERS: tuple[str, ...] = (
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "api-key",
    "apikey",
    "private-key",
    "authorization",
    "cookie",
    "auth",
    "jwt",
    "bearer",
    "session",
    "signature",
    "hmac",
)

SAFE_HEADER_ALLOWLIST: frozenset[str] = frozenset(
    {
        "accept",
        "accept-encoding",
        "cache-control",
        "content-length",
        "content-type",
        "host",
        "traceparent",
        "tracestate",
        "user-agent",
        "x-correlation-id",
        "x-forwarded-proto",
        "x-principal-id",
        "x-principal-roles",
        "x-request-id",
        "x-tool-caller",
        "x-trace-id",
    }
)

_BINARY_CONTENT_TYPE_PREFIXES: tuple[str, ...] = (
    "image/",
    "video/",
    "audio/",
    "font/",
    "multipart/form-data",
)

_BINARY_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-protobuf",
        "application/protobuf",
        "application/grpc",
        "application/wasm",
        "application/msgpack",
    }
)

REDACTED_VALUE = "[REDACTED]"


def mask_sensitive_value(raw: str, prefix: int = 4, suffix: int = 4) -> str:
    """Masks sensitive strings without exposing the majority of short secrets or PII."""
    if not raw or len(raw) <= 6:
        return "***"

    safe_prefix = max(0, prefix)
    safe_suffix = max(0, suffix)
    max_visible = max(2, len(raw) // 3)
    if safe_prefix + safe_suffix > max_visible or (len(raw) - safe_prefix - safe_suffix) < 4:
        vis_prefix = min(safe_prefix, max(1, max_visible // 2)) if safe_prefix > 0 else 0
        vis_suffix = min(safe_suffix, max(0, max_visible - vis_prefix)) if safe_suffix > 0 else 0
        if vis_prefix + vis_suffix == 0 or (len(raw) - vis_prefix - vis_suffix) < 4:
            return "***"
        safe_prefix, safe_suffix = vis_prefix, vis_suffix

    return f"{raw[:safe_prefix]}...{raw[-safe_suffix:]}" if safe_suffix > 0 else f"{raw[:safe_prefix]}..."


def mask_principal_id(principal_id: str, *, key: bytes | None = None) -> str:
    """Produces a deterministic, non-reversible pseudonym for a principal identifier."""
    if not principal_id:
        return ""
    raw = principal_id.encode("utf-8", errors="replace")
    if key:
        digest = hmac.new(key, raw, hashlib.sha256).hexdigest()[:12]
    else:
        digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"p:{digest}"


def is_binary_content_type(content_type: str | None) -> bool:
    """Returns True for known binary or multipart media types."""
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type:
        return False
    if media_type in _BINARY_CONTENT_TYPES:
        return True
    return media_type.startswith(_BINARY_CONTENT_TYPE_PREFIXES)


def _decode_nonbytes_latin1(raw: object) -> str:
    if isinstance(raw, (bytearray, memoryview)):
        return bytes(raw).decode("latin-1")
    return str(raw)


def should_skip_body(headers: Iterable[tuple[bytes, bytes]] | dict[str, str] | None) -> bool:
    """Single-pass check returning True if headers indicate compressed or binary/multipart bodies."""
    if not headers:
        return False
    if isinstance(headers, dict):
        for k, v in headers.items():
            kl = str(k).lower()
            if kl == "content-encoding":
                vl = str(v).strip().lower()
                if vl and vl != "identity":
                    return True
            elif kl == "content-type":
                if is_binary_content_type(str(v)):
                    return True
        return False
    for pair in headers:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        raw_k, raw_v = pair
        if type(raw_k) is bytes:
            if len(raw_k) < 12 or raw_k == b"content-length":
                continue
            if raw_k == b"content-encoding":
                val = (
                    raw_v.decode("latin-1")
                    if type(raw_v) is bytes
                    else _decode_nonbytes_latin1(raw_v)
                ).strip().lower()
                if val and val != "identity":
                    return True
                continue
            if raw_k == b"content-type":
                if raw_v == b"application/json":
                    continue
                val = (
                    raw_v.decode("latin-1")
                    if type(raw_v) is bytes
                    else _decode_nonbytes_latin1(raw_v)
                )
                if is_binary_content_type(val):
                    return True
                continue
            key = raw_k.decode("latin-1").strip().lower()
        else:
            key = _decode_nonbytes_latin1(raw_k).strip().lower()
        if key == "content-encoding":
            val = (
                raw_v.decode("latin-1")
                if type(raw_v) is bytes
                else _decode_nonbytes_latin1(raw_v)
            ).strip().lower()
            if val and val != "identity":
                return True
        elif key == "content-type":
            val = (
                raw_v.decode("latin-1")
                if type(raw_v) is bytes
                else _decode_nonbytes_latin1(raw_v)
            )
            if is_binary_content_type(val):
                return True
    return False


def has_content_encoding(headers: Iterable[tuple[bytes, bytes]] | dict[str, str] | None) -> bool:
    items = headers.items() if isinstance(headers, dict) else headers or ()
    for pair in items:
        if isinstance(pair, (tuple, list)) and len(pair) == 2:
            raw_k, raw_v = pair
            key = (
                bytes(raw_k).decode("latin-1")
                if isinstance(raw_k, (bytes, bytearray, memoryview))
                else str(raw_k)
            ).strip().lower()
            if key == "content-encoding":
                val = (
                    bytes(raw_v).decode("latin-1")
                    if isinstance(raw_v, (bytes, bytearray, memoryview))
                    else str(raw_v)
                ).strip().lower()
                if val and val != "identity":
                    return True
    return False


def extract_content_type(raw_headers: Iterable[tuple[bytes, bytes]] | dict[str, str] | None) -> str:
    """Extracts the content-type header value cheaply without decoding unrelated headers."""
    if not raw_headers:
        return ""
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if str(k).lower() == "content-type":
                return str(v)
        return ""
    for item in raw_headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            continue
        key_bytes, val_bytes = item
        if isinstance(key_bytes, (bytes, bytearray)) and bytes(key_bytes).lower() == b"content-type":
            if isinstance(val_bytes, (bytes, bytearray)):
                return bytes(val_bytes).decode("latin-1")
            return str(val_bytes)
    return ""


@dataclass(frozen=True, slots=True)
class PrivacyPolicy:
    """Controls header redaction, body capture, binary skipping, and principal pseudonymization."""

    header_mode: Literal["redact_sensitive", "allowlist", "drop_all"] = "redact_sensitive"
    capture_request_body: bool = True
    capture_response_body: bool = True
    capture_literal_path: bool = True
    mask_principal: bool = False
    pseudonym_key: bytes | None = None
    skip_binary_bodies: bool = True
    additional_sensitive_headers: frozenset[str] = frozenset()
    allowed_headers: frozenset[str] = SAFE_HEADER_ALLOWLIST

    def __post_init__(self) -> None:
        if self.header_mode not in ("redact_sensitive", "allowlist", "drop_all"):
            raise ValueError("Invalid header_mode")
        for field in ("additional_sensitive_headers", "allowed_headers"):
            names = getattr(self, field)
            object.__setattr__(self, field, frozenset(name.strip().lower() for name in names))
        if self.mask_principal and not self.pseudonym_key:
            object.__setattr__(self, "pseudonym_key", os.urandom(32))

    @classmethod
    def standard(cls) -> "PrivacyPolicy":
        """Default compatibility policy: captures bodies and redacts credential headers."""
        return cls()

    @classmethod
    def minimal(cls, *, pseudonym_key: bytes | None = None) -> "PrivacyPolicy":
        """Strict data-minimization policy: metadata-only headers, no bodies, pseudonymized principals."""
        return cls(
            header_mode="allowlist",
            capture_request_body=False,
            capture_response_body=False,
            capture_literal_path=False,
            mask_principal=True,
            pseudonym_key=pseudonym_key if pseudonym_key is not None else os.urandom(32),
            skip_binary_bodies=True,
        )

    def is_sensitive_header(self, header_name: str) -> bool:
        lowered = header_name.lower()
        if lowered in SENSITIVE_HEADER_NAMES or lowered in self.additional_sensitive_headers:
            return True
        if lowered in SAFE_HEADER_ALLOWLIST:
            return False
        return any(marker in lowered for marker in _SENSITIVE_HEADER_MARKERS)

    def sanitize_headers(
        self,
        raw_headers: Iterable[tuple[bytes, bytes]] | dict[str, str] | None,
    ) -> dict[str, str]:
        if not raw_headers or self.header_mode == "drop_all":
            return {}

        items: Iterable[tuple[object, object]]
        if isinstance(raw_headers, dict):
            items = raw_headers.items()
        else:
            items = raw_headers

        allowlist_mode = self.header_mode == "allowlist"
        allowed = self.allowed_headers
        mask_principal = self.mask_principal
        sanitized: dict[str, str] = {}
        for entry in items:
            if not isinstance(entry, (tuple, list)) or len(entry) != 2:
                continue
            raw_k, raw_v = entry
            key_raw = (
                raw_k.decode("latin-1")
                if type(raw_k) is bytes
                else _decode_nonbytes_latin1(raw_k)
            )
            key = key_raw.strip().lower()
            if not key or (mask_principal and key == "x-principal-id"):
                continue

            if allowlist_mode:
                if key not in allowed or self.is_sensitive_header(key):
                    continue
            elif self.is_sensitive_header(key):
                sanitized[key] = REDACTED_VALUE
                continue

            val = (
                raw_v.decode("latin-1")
                if type(raw_v) is bytes
                else _decode_nonbytes_latin1(raw_v)
            )
            if key in sanitized:
                sanitized[key] = f"{sanitized[key]}, {val}"
            else:
                sanitized[key] = val

        return sanitized

    def sanitize_request_with_auth(
        self,
        raw_headers: Iterable[tuple[bytes, bytes]] | dict[str, str] | None,
        *,
        need_principal: bool,
        need_roles: bool,
    ) -> tuple[dict[str, str], str, tuple[str, ...]]:
        """Single-pass header sanitization and optional x-principal-id / x-principal-roles extraction."""
        if not raw_headers:
            return {}, "", ()

        drop_all = self.header_mode == "drop_all"
        if drop_all and not need_principal and not need_roles:
            return {}, "", ()

        items: Iterable[tuple[object, object]] = raw_headers.items() if isinstance(raw_headers, dict) else raw_headers
        allowlist_mode = self.header_mode == "allowlist"
        allowed = self.allowed_headers
        mask_principal = self.mask_principal
        sanitized: dict[str, str] = {}
        principal_id = ""
        roles: tuple[str, ...] = ()

        for entry in items:
            if not isinstance(entry, (tuple, list)) or len(entry) != 2:
                continue
            raw_k, raw_v = entry
            key_raw = (
                raw_k.decode("latin-1")
                if type(raw_k) is bytes
                else _decode_nonbytes_latin1(raw_k)
            )
            key = key_raw.strip().lower()
            if not key:
                continue

            decoded_val: str | None = None
            is_sensitive = self.is_sensitive_header(key)
            can_extract = (
                not drop_all
                and not is_sensitive
                and (not allowlist_mode or key in allowed)
            )
            if can_extract and need_principal and not principal_id and key == "x-principal-id":
                decoded_val = (
                    raw_v.decode("latin-1")
                    if type(raw_v) is bytes
                    else _decode_nonbytes_latin1(raw_v)
                )
                principal_id = decoded_val.strip()
            elif can_extract and need_roles and not roles and key == "x-principal-roles":
                decoded_val = (
                    raw_v.decode("latin-1")
                    if type(raw_v) is bytes
                    else _decode_nonbytes_latin1(raw_v)
                )
                roles = tuple(r.strip() for r in decoded_val.split(",") if r.strip())

            if drop_all or (mask_principal and key == "x-principal-id"):
                continue
            if allowlist_mode:
                if key not in allowed or self.is_sensitive_header(key):
                    continue
            elif self.is_sensitive_header(key):
                sanitized[key] = REDACTED_VALUE
                continue

            if decoded_val is None:
                decoded_val = (
                    raw_v.decode("latin-1")
                    if type(raw_v) is bytes
                    else _decode_nonbytes_latin1(raw_v)
                )
            sanitized[key] = (
                f"{sanitized[key]}, {decoded_val}" if key in sanitized else decoded_val
            )

        return sanitized, principal_id, roles
