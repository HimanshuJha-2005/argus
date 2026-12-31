"""Validated configuration for the Python Runtime Sensor and exporter."""

from __future__ import annotations

import math

import os
from dataclasses import dataclass, field
from typing import Mapping
from urllib.parse import urlparse

from argus_python.privacy import PrivacyPolicy
from argus_python.telemetry import L1_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES

DEFAULT_COLLECTOR_URL = "http://127.0.0.1:4319/v1/telemetry"
DEFAULT_BUFFER_CAPACITY = 16_384
DEFAULT_MAX_BUFFER_BYTES = 64 * 1024 * 1024  # 64 MiB cap prevents 2 GiB worst-case memory spikes
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FRAMEWORK_DOC_PATHS = frozenset(
    {
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
        "/v3/api-docs",
        "/v3/api-docs.yaml",
        "/swagger-ui.html",
    }
)


def is_loopback_url(url: str) -> bool:
    """Returns True only if url targets local loopback HTTP/HTTPS."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOOPBACK_HOSTS


def _parse_bool(raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean setting: {raw!r}")


@dataclass(frozen=True, slots=True)
class SensorConfig:
    """Immutable, validated configuration for ArgusASGIMiddleware and LoopbackExporter."""

    service_name: str = "argus-python-service"
    collector_url: str = DEFAULT_COLLECTOR_URL
    uds_path: str | None = None
    buffer_capacity: int = DEFAULT_BUFFER_CAPACITY
    max_buffer_bytes: int | None = DEFAULT_MAX_BUFFER_BYTES
    l1_payload_bytes: int = L1_PAYLOAD_BYTES
    max_payload_bytes: int = MAX_PAYLOAD_BYTES
    batch_size: int = 100
    flush_interval_seconds: float = 0.10
    failure_threshold: int = 50
    cooldown_seconds: float = 60.0
    request_timeout_seconds: float = 5.0
    enable_exporter: bool = True
    allow_remote_collector: bool = False
    trust_identity_headers: bool = False
    collector_token: str = ""
    exclude_paths: frozenset[str] = frozenset()
    privacy: PrivacyPolicy = field(default_factory=PrivacyPolicy.standard)

    def __post_init__(self) -> None:
        if not self.service_name or not self.service_name.strip():
            raise ValueError("service_name must be non-empty")
        if self.allow_remote_collector or not is_loopback_url(self.collector_url):
            raise ValueError(
                "collector_url must target loopback and remote export must stay disabled"
            )
        if self.buffer_capacity <= 0 or (self.buffer_capacity & (self.buffer_capacity - 1)) != 0:
            raise ValueError(f"buffer_capacity must be a positive power of two: {self.buffer_capacity}")
        if self.max_buffer_bytes is not None and self.max_buffer_bytes <= 0:
            raise ValueError(f"max_buffer_bytes must be positive or None: {self.max_buffer_bytes}")
        if self.l1_payload_bytes <= 0 or self.l1_payload_bytes > MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"l1_payload_bytes must be between 1 and {MAX_PAYLOAD_BYTES}: {self.l1_payload_bytes}"
            )
        if self.max_payload_bytes <= 0 or self.max_payload_bytes > MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"max_payload_bytes must be between 1 and {MAX_PAYLOAD_BYTES}: {self.max_payload_bytes}"
            )
        if self.batch_size <= 0:
            raise ValueError(f"batch_size must be positive: {self.batch_size}")
        if not math.isfinite(self.flush_interval_seconds) or self.flush_interval_seconds <= 0:
            raise ValueError(f"flush_interval_seconds must be positive: {self.flush_interval_seconds}")
        if self.failure_threshold <= 0:
            raise ValueError(f"failure_threshold must be positive: {self.failure_threshold}")
        if not math.isfinite(self.cooldown_seconds) or self.cooldown_seconds < 0:
            raise ValueError(f"cooldown_seconds must be non-negative: {self.cooldown_seconds}")
        if not math.isfinite(self.request_timeout_seconds) or self.request_timeout_seconds <= 0:
            raise ValueError(f"request_timeout_seconds must be positive: {self.request_timeout_seconds}")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "SensorConfig":
        source = os.environ if env is None else env
        privacy_mode = (source.get("ARGUS_PRIVACY_MODE") or "standard").strip().lower()
        if privacy_mode == "minimal":
            privacy = PrivacyPolicy.minimal()
        elif privacy_mode == "standard":
            privacy = PrivacyPolicy.standard()
        else:
            raise ValueError(f"Unsupported ARGUS_PRIVACY_MODE: {privacy_mode!r}")

        max_buf_raw = source.get("ARGUS_MAX_BUFFER_BYTES")
        max_buffer_bytes = (
            DEFAULT_MAX_BUFFER_BYTES
            if max_buf_raw is None
            else (None if max_buf_raw.strip().lower() == "none" else int(max_buf_raw))
        )
        flush_ms_raw = source.get("ARGUS_FLUSH_INTERVAL_MS")
        flush_interval_seconds = float(flush_ms_raw) / 1000.0 if flush_ms_raw is not None else 0.10
        timeout_raw = source.get("ARGUS_REQUEST_TIMEOUT_SECONDS")
        request_timeout_seconds = float(timeout_raw) if timeout_raw is not None else 5.0
        exclude_raw = source.get("ARGUS_EXCLUDE_PATHS") or ""
        exclude_paths = frozenset(p.strip() for p in exclude_raw.split(",") if p.strip())

        return cls(
            service_name=source.get("ARGUS_SERVICE_NAME", "argus-python-service"),
            collector_url=source.get("ARGUS_COLLECTOR_URL", DEFAULT_COLLECTOR_URL),
            uds_path=source.get("ARGUS_UDS_PATH") or None,
            buffer_capacity=int(source.get("ARGUS_BUFFER_CAPACITY", DEFAULT_BUFFER_CAPACITY)),
            max_buffer_bytes=max_buffer_bytes,
            l1_payload_bytes=int(source.get("ARGUS_L1_PAYLOAD_BYTES", L1_PAYLOAD_BYTES)),
            max_payload_bytes=int(source.get("ARGUS_MAX_PAYLOAD_BYTES", MAX_PAYLOAD_BYTES)),
            batch_size=int(source.get("ARGUS_BATCH_SIZE", 100)),
            flush_interval_seconds=flush_interval_seconds,
            failure_threshold=int(source.get("ARGUS_FAILURE_THRESHOLD", 50)),
            cooldown_seconds=float(source.get("ARGUS_COOLDOWN_SECONDS", 60.0)),
            request_timeout_seconds=request_timeout_seconds,
            enable_exporter=_parse_bool(source.get("ARGUS_ENABLE_EXPORTER", "true")),
            allow_remote_collector=_parse_bool(source.get("ARGUS_ALLOW_REMOTE_COLLECTOR", "false")),
            trust_identity_headers=_parse_bool(source.get("ARGUS_TRUST_IDENTITY_HEADERS", "false")),
            collector_token=source.get("ARGUS_COLLECTOR_TOKEN", "").strip(),
            exclude_paths=exclude_paths,
            privacy=privacy,
        )
