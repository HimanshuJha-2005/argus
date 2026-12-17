"""Local Collector stub on 127.0.0.1:4319 ingesting TelemetryEvents and serving argus-ui."""

from __future__ import annotations

import base64
import hmac
import math
import os
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from argus_python.scanners.inspector import PayloadInspector
from argus_python.schema import SchemaAccumulator

MAX_BATCH_EVENTS = 1000
MAX_B64_CHARS = 131_072
MAX_ENDPOINTS = 2048
MAX_PRODUCERS = 256
MAX_LABELS_PER_ENDPOINT = 256
MAX_ACCUMULATORS_PER_ENDPOINT = 32
MAX_DURATION_NANOS = 86_400_000_000_000  # 24h in ns; prevents IEEE-754 float OverflowError
MAX_ALERTS = 200
_ALLOWED_ORIGINS = frozenset(
    {
        "http://localhost:4000",
        "http://127.0.0.1:4000",
        "http://localhost:4319",
        "http://127.0.0.1:4319",
    }
)
_ALERT_SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}


class TelemetryBatchIn(BaseModel):
    service: str = "argus-python-service"
    runtime: str = "python-asgi"
    producer_id: str | None = None
    dropped_events_total: int = 0
    export_failed_events_total: int = 0
    events: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_BATCH_EVENTS)


@dataclass
class EndpointRecord:
    service: str
    runtime: str
    http_method: str
    route_template: str
    request_count: int = 0
    durations_ns: list[int] = field(default_factory=list)
    status_codes: set[int] = field(default_factory=set)
    principals: set[str] = field(default_factory=set)
    roles: set[str] = field(default_factory=set)
    tool_callers: set[str] = field(default_factory=set)
    sample_paths: list[str] = field(default_factory=list)
    request_accumulators: dict[str, SchemaAccumulator] = field(default_factory=dict)
    response_accumulators: dict[tuple[int, str], SchemaAccumulator] = field(default_factory=dict)
    leak_count: int = 0
    incomplete_inspection_count: int = 0
    is_shadow: bool = False
    has_drift: bool = False
    drift_reasons: list[str] = field(default_factory=list)

    @property
    def endpoint_key(self) -> str:
        return f"{self.http_method} {self.route_template}"

    @property
    def request_schema(self) -> dict[str, Any]:
        for media_type in ("application/json", *sorted(self.request_accumulators)):
            acc = self.request_accumulators.get(media_type)
            if acc and acc.schema:
                return acc.schema
        return {}

    @property
    def response_schema(self) -> dict[str, Any]:
        for (status, _media), acc in sorted(self.response_accumulators.items()):
            if 200 <= status < 300 and acc.schema:
                return acc.schema
        for (_status, _media), acc in sorted(self.response_accumulators.items()):
            if acc.schema:
                return acc.schema
        return {}


class CollectorState:
    """In-memory telemetry store, OpenAPI 3.1 synthesizer, and contract comparator."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._inspector = PayloadInspector()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.endpoints: dict[str, EndpointRecord] = {}
            self.alerts: list[dict[str, Any]] = []
            self._producer_drops: dict[str, int] = {}
            self._producer_export_failures: dict[str, int] = {}
            self.committed_contract: dict[str, Any] | None = None

    @property
    def dropped_events_total(self) -> int:
        with self._lock:
            return sum(self._producer_drops.values())

    @property
    def export_failed_events_total(self) -> int:
        with self._lock:
            return sum(self._producer_export_failures.values())

    @staticmethod
    def _validate_contract(contract: Any) -> dict[str, Any]:
        if not isinstance(contract, dict):
            raise ValueError("Contract must be a JSON object")
        paths = contract.get("paths")
        if paths is not None:
            if not isinstance(paths, dict):
                raise ValueError("Contract 'paths' must be a JSON object")
            for path_key, path_spec in paths.items():
                if not isinstance(path_key, str) or not isinstance(path_spec, dict):
                    raise ValueError("Each contract path entry must be an object")
                for method_key, op_spec in path_spec.items():
                    if not isinstance(method_key, str) or not isinstance(op_spec, dict):
                        raise ValueError("Each contract operation entry must be an object")
        return contract

    def set_contract(self, contract: dict[str, Any]) -> None:
        validated = self._validate_contract(contract)
        with self._lock:
            previous = self.committed_contract
            self.committed_contract = validated
            try:
                for ep in self.endpoints.values():
                    self._evaluate_contract(ep)
            except Exception:
                self.committed_contract = previous
                raise

    def ingest_batch(self, batch: TelemetryBatchIn) -> int:
        producer_key = str(batch.producer_id or f"{batch.service}:{batch.runtime}")[:128]
        with self._lock:
            if producer_key in self._producer_drops or len(self._producer_drops) < MAX_PRODUCERS:
                self._producer_drops[producer_key] = max(
                    self._producer_drops.get(producer_key, 0),
                    max(0, int(batch.dropped_events_total)),
                )
            if (
                producer_key in self._producer_export_failures
                or len(self._producer_export_failures) < MAX_PRODUCERS
            ):
                self._producer_export_failures[producer_key] = max(
                    self._producer_export_failures.get(producer_key, 0),
                    max(0, int(batch.export_failed_events_total)),
                )
            ingested = 0
            for raw in batch.events[:MAX_BATCH_EVENTS]:
                if isinstance(raw, dict):
                    self._ingest_single(batch.service, batch.runtime, raw)
                    ingested += 1
            return ingested

    @staticmethod
    def _extract_media_type(headers: dict[str, Any]) -> str:
        for k, v in headers.items():
            if str(k).lower() == "content-type" and v:
                return str(v).split(";", 1)[0].strip().lower() or "application/json"
        return "application/json"

    def _ingest_single(self, service: str, runtime: str, raw: dict[str, Any]) -> None:
        method = str(raw.get("http_method") or "GET").upper()
        template = str(raw.get("route_template") or raw.get("path") or "/unknown")
        path = str(raw.get("path") or template)
        status = int(raw.get("response_status") or 200)
        duration_ns = max(0, min(int(raw.get("duration_nanos") or 0), MAX_DURATION_NANOS))
        principal_id = str(raw.get("principal_id") or "")[:256]
        roles = [str(r)[:64] for r in (raw.get("roles") or [])[:32]]

        key = f"{service}:{method} {template}"
        ep = self.endpoints.get(key)
        if ep is None:
            if len(self.endpoints) >= MAX_ENDPOINTS:
                return
            ep = EndpointRecord(
                service=service,
                runtime=runtime,
                http_method=method,
                route_template=template,
            )
            self.endpoints[key] = ep

        ep.request_count += 1
        ep.durations_ns.append(duration_ns)
        if len(ep.durations_ns) > 500:
            ep.durations_ns.pop(0)
        ep.status_codes.add(status)
        if principal_id and (principal_id in ep.principals or len(ep.principals) < MAX_LABELS_PER_ENDPOINT):
            ep.principals.add(principal_id)
        for r in roles:
            if r in ep.roles or len(ep.roles) < MAX_LABELS_PER_ENDPOINT:
                ep.roles.add(r)
        if path not in ep.sample_paths and len(ep.sample_paths) < 5:
            ep.sample_paths.append(path[:512])

        req_headers = raw.get("request_headers") or {}
        resp_headers = raw.get("response_headers") or {}
        tool_caller = self._detect_tool_caller(req_headers)
        if tool_caller and (tool_caller in ep.tool_callers or len(ep.tool_callers) < MAX_LABELS_PER_ENDPOINT):
            ep.tool_callers.add(tool_caller[:128])

        req_bytes = self._decode_b64(raw.get("request_payload"))
        resp_bytes = self._decode_b64(raw.get("response_payload"))
        payload_truncated = bool(raw.get("payload_truncated", False))

        if req_bytes:
            req_ct = self._extract_media_type(req_headers)
            if req_ct in ep.request_accumulators or len(ep.request_accumulators) < MAX_ACCUMULATORS_PER_ENDPOINT:
                ep.request_accumulators.setdefault(req_ct, SchemaAccumulator()).observe(
                    req_bytes, is_truncated=payload_truncated
                )
        if resp_bytes:
            resp_ct = self._extract_media_type(resp_headers)
            resp_key = (status, resp_ct)
            if resp_key in ep.response_accumulators or len(ep.response_accumulators) < MAX_ACCUMULATORS_PER_ENDPOINT:
                ep.response_accumulators.setdefault(resp_key, SchemaAccumulator()).observe(
                    resp_bytes, is_truncated=payload_truncated
                )

        req_report = self._inspector.inspect(req_bytes)
        resp_report = self._inspector.inspect(resp_bytes)

        if payload_truncated or req_report.inspection_truncated or resp_report.inspection_truncated:
            ep.incomplete_inspection_count += 1

        for source_label, report in (("request", req_report), ("response", resp_report)):
            for finding in report.findings:
                ep.leak_count += 1
                self._insert_alert(
                    {
                        "id": f"{raw.get('event_id', 'evt')}-{len(self.alerts)}",
                        "timestamp_epoch_ms": raw.get("timestamp_epoch_ms"),
                        "service": service,
                        "endpoint": ep.endpoint_key,
                        "category": finding.category.value,
                        "severity": finding.severity.value,
                        "description": f"{finding.description} ({source_label})",
                        "matched_sample": finding.matched_sample,
                        "inspection_truncated": bool(report.inspection_truncated or payload_truncated),
                        "findings_suppressed": report.findings_suppressed,
                    }
                )
        self._evaluate_contract(ep)

    def _insert_alert(self, alert: dict[str, Any]) -> None:
        self.alerts.insert(0, alert)
        if len(self.alerts) <= MAX_ALERTS:
            return
        # Evict the oldest lowest-severity alert so LOW noise cannot flush CRITICAL/HIGH alerts.
        new_rank = _ALERT_SEVERITY_RANK.get(str(alert.get("severity", "LOW")), 0)
        drop_idx = len(self.alerts) - 1
        lowest_rank = _ALERT_SEVERITY_RANK.get(str(self.alerts[drop_idx].get("severity", "LOW")), 0)
        for idx in range(len(self.alerts) - 1, -1, -1):
            r = _ALERT_SEVERITY_RANK.get(str(self.alerts[idx].get("severity", "LOW")), 0)
            if r < lowest_rank:
                lowest_rank = r
                drop_idx = idx
                if lowest_rank == 0:
                    break
        if lowest_rank <= new_rank or len(self.alerts) > MAX_ALERTS:
            self.alerts.pop(drop_idx)
        else:
            self.alerts.pop()

    @staticmethod
    def _contract_base_prefixes(contract: dict[str, Any]) -> list[str]:
        prefixes: list[str] = []
        seen: set[str] = set()
        servers = contract.get("servers")
        if isinstance(servers, list):
            for srv in servers:
                if not isinstance(srv, dict) or not srv.get("url"):
                    continue
                raw_path = urlparse(str(srv["url"])).path.rstrip("/")
                if not raw_path or raw_path == "/":
                    continue
                parts = [p for p in raw_path.split("/") if p]
                for i in range(len(parts)):
                    cand = "/" + "/".join(parts[i:])
                    if cand not in seen:
                        seen.add(cand)
                        prefixes.append(cand)
        return prefixes

    @classmethod
    def _resolve_path_spec(cls, contract: dict[str, Any], route_template: str) -> dict[str, Any] | None:
        paths = contract.get("paths") or {}
        direct = paths.get(route_template)
        if isinstance(direct, dict):
            return direct
        for prefix in cls._contract_base_prefixes(contract):
            if route_template.startswith(prefix + "/"):
                stripped = route_template[len(prefix):]
                candidate = paths.get(stripped)
                if isinstance(candidate, dict):
                    return candidate
        return None

    @staticmethod
    def _resolve_schema(contract: dict[str, Any], schema: Any, seen_refs: frozenset[str] = frozenset()) -> dict[str, Any]:
        if not isinstance(schema, dict):
            return {}
        ref = schema.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/") and ref not in seen_refs:
            target: Any = contract
            for part in ref[2:].split("/"):
                unescaped = part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and unescaped in target:
                    target = target[unescaped]
                else:
                    target = None
                    break
            if isinstance(target, dict):
                return CollectorState._resolve_schema(contract, target, seen_refs | {ref})
        return schema

    @classmethod
    def _schema_types(cls, schema: dict[str, Any]) -> set[str]:
        raw_type = schema.get("type")
        types: set[str] = set()
        if isinstance(raw_type, str):
            types.add(raw_type)
        elif isinstance(raw_type, list):
            types.update(str(t) for t in raw_type)
        if schema.get("nullable") is True:
            types.add("null")
        return types

    @classmethod
    def _find_schema_drift(
        cls,
        contract: dict[str, Any],
        declared: Any,
        observed: Any,
        *,
        path: str = "",
        seen_refs: frozenset[str] = frozenset(),
    ) -> list[str]:
        dec = cls._resolve_schema(contract, declared, seen_refs)
        obs = observed if isinstance(observed, dict) else {}
        if not dec or not obs:
            return []

        reasons: list[str] = []
        dec_types = cls._schema_types(dec)
        obs_types = cls._schema_types(obs)
        if dec_types and obs_types:
            # JSON Schema / OpenAPI allows integers where "number" is declared.
            allowed_obs = set(dec_types)
            if "number" in allowed_obs:
                allowed_obs.add("integer")
            if not obs_types.issubset(allowed_obs):
                loc = path or "<root>"
                reasons.append(f"type mismatch at '{loc}': declared {sorted(dec_types)}, observed {sorted(obs_types)}")
                return reasons

        if "object" in dec_types and "object" in obs_types:
            dec_props = dec.get("properties")
            obs_props = obs.get("properties")
            if isinstance(dec_props, dict) and isinstance(obs_props, dict):
                allow_extra = bool(dec.get("additionalProperties"))
                if not allow_extra:
                    for key in sorted(obs_props):
                        if key not in dec_props:
                            field_loc = f"{path}.{key}" if path else key
                            reasons.append(f"undocumented property '{field_loc}'")
                for req_key in dec.get("required") or []:
                    if req_key not in obs_props:
                        field_loc = f"{path}.{req_key}" if path else req_key
                        reasons.append(f"missing required property '{field_loc}'")
                for key, obs_child in obs_props.items():
                    if key in dec_props:
                        child_loc = f"{path}.{key}" if path else key
                        reasons.extend(
                            cls._find_schema_drift(
                                contract, dec_props[key], obs_child, path=child_loc, seen_refs=seen_refs
                            )
                        )

        if "array" in dec_types and "array" in obs_types and "items" in dec and "items" in obs:
            item_loc = f"{path}[]" if path else "[]"
            reasons.extend(
                cls._find_schema_drift(
                    contract, dec["items"], obs["items"], path=item_loc, seen_refs=seen_refs
                )
            )
        return reasons

    @staticmethod
    def _media_spec_matches(declared_content: dict[str, Any], media_type: str) -> dict[str, Any] | None:
        if media_type in declared_content and isinstance(declared_content[media_type], dict):
            return declared_content[media_type]
        type_prefix = media_type.split("/", 1)[0] + "/*" if "/" in media_type else "*/*"
        for wildcard in (type_prefix, "*/*"):
            if wildcard in declared_content and isinstance(declared_content[wildcard], dict):
                return declared_content[wildcard]
        return None

    def _evaluate_contract(self, ep: EndpointRecord) -> None:
        if not self.committed_contract:
            ep.is_shadow = False
            ep.has_drift = False
            ep.drift_reasons = []
            return
        path_spec = self._resolve_path_spec(self.committed_contract, ep.route_template)
        if not isinstance(path_spec, dict) or ep.http_method.lower() not in path_spec:
            ep.is_shadow = True
            ep.has_drift = False
            ep.drift_reasons = []
            return
        ep.is_shadow = False
        op_spec = path_spec[ep.http_method.lower()]
        responses_spec = op_spec.get("responses") or {}
        declared_statuses = {str(k) for k in responses_spec.keys()}
        observed_statuses = {str(s) for s in ep.status_codes}

        reasons: list[str] = []
        req_body_spec = op_spec.get("requestBody")
        if isinstance(req_body_spec, dict) and ep.request_accumulators:
            resolved_rb = self._resolve_schema(self.committed_contract, req_body_spec)
            req_content = resolved_rb.get("content")
            if isinstance(req_content, dict) and req_content:
                for media_type, acc in sorted(ep.request_accumulators.items()):
                    media_entry = self._media_spec_matches(req_content, media_type)
                    if media_entry is None:
                        reasons.append(f"requestBody: undeclared media type '{media_type}'")
                        continue
                    if acc.schema and isinstance(media_entry.get("schema"), dict):
                        for detail in self._find_schema_drift(
                            self.committed_contract, media_entry["schema"], acc.schema
                        ):
                            reasons.append(f"requestBody: {detail}")

        if declared_statuses and "default" not in declared_statuses:
            undeclared = sorted(observed_statuses - declared_statuses)
            if undeclared:
                reasons.append(f"undeclared HTTP status(es): {', '.join(undeclared)}")

        for (status, media_type), acc in sorted(ep.response_accumulators.items()):
            resp_spec = responses_spec.get(str(status)) or responses_spec.get("default")
            if not isinstance(resp_spec, dict):
                continue
            declared_content = resp_spec.get("content")
            if not isinstance(declared_content, dict) or not declared_content:
                continue
            media_entry = self._media_spec_matches(declared_content, media_type)
            if media_entry is None:
                reasons.append(f"HTTP {status}: undeclared media type '{media_type}'")
                continue
            if acc.schema and isinstance(media_entry.get("schema"), dict):
                for detail in self._find_schema_drift(
                    self.committed_contract, media_entry["schema"], acc.schema
                ):
                    reasons.append(f"HTTP {status}: {detail}")

        ep.drift_reasons = list(dict.fromkeys(reasons))[:20]
        ep.has_drift = bool(ep.drift_reasons)

    @staticmethod
    def _detect_tool_caller(headers: dict[str, Any]) -> str:
        explicit = headers.get("x-tool-caller")
        if explicit:
            return str(explicit)
        ua = str(headers.get("user-agent") or "").lower()
        for name, label in (
            ("claude", "Claude Tool Caller"),
            ("openai", "OpenAI Tool Caller"),
            ("gpt", "GPT Tool Caller"),
            ("deepseek", "DeepSeek Tool Caller"),
        ):
            if name in ua:
                return label
        return ""

    @staticmethod
    def _decode_b64(val: Any) -> bytes:
        if not val or not isinstance(val, str):
            return b""
        bounded = val[:MAX_B64_CHARS]
        try:
            return base64.b64decode(bounded.encode("ascii"))
        except Exception:
            return bounded.encode("utf-8", errors="replace")

    @staticmethod
    def _percentile_ns(sorted_vals: list[int], quantile: float) -> int:
        if not sorted_vals:
            return 0
        idx = min(len(sorted_vals) - 1, max(0, math.ceil(quantile * len(sorted_vals)) - 1))
        return sorted_vals[idx]

    def list_alerts(self, service: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if not service:
                return list(self.alerts)
            return [a for a in self.alerts if a.get("service") == service]

    def build_topology(self, service: str | None = None) -> dict[str, Any]:
        with self._lock:
            services: dict[str, int] = {}
            callers: set[str] = set()
            endpoints_out: list[dict[str, Any]] = []
            all_durations: list[int] = []
            warm_durations: list[int] = []

            for key, ep in self.endpoints.items():
                if service and ep.service != service:
                    continue
                services[ep.service] = services.get(ep.service, 0) + ep.request_count
                callers.update(ep.tool_callers)
                sorted_d = sorted(ep.durations_ns) or [0]
                all_durations.extend(sorted_d)
                if len(ep.durations_ns) > 1:
                    warm_durations.extend(ep.durations_ns[1:])
                p50 = self._percentile_ns(sorted_d, 0.50)
                p99 = self._percentile_ns(sorted_d, 0.99)
                endpoints_out.append(
                    {
                        "id": key,
                        "service": ep.service,
                        "runtime": ep.runtime,
                        "http_method": ep.http_method,
                        "route_template": ep.route_template,
                        "endpoint": ep.endpoint_key,
                        "request_count": ep.request_count,
                        "p50_ms": round(p50 / 1_000_000, 3),
                        "p99_ms": round(p99 / 1_000_000, 3),
                        "status_codes": sorted(ep.status_codes),
                        "principals": sorted(ep.principals),
                        "roles": sorted(ep.roles),
                        "tool_callers": sorted(ep.tool_callers),
                        "tool_caller_attribution": "self-reported",
                        "sample_paths": ep.sample_paths,
                        "request_schema": ep.request_schema,
                        "response_schema": ep.response_schema,
                        "leak_count": ep.leak_count,
                        "incomplete_inspection_count": ep.incomplete_inspection_count,
                        "is_shadow": ep.is_shadow,
                        "has_drift": ep.has_drift,
                        "drift_reasons": list(ep.drift_reasons),
                    }
                )

            sorted_all = sorted(all_durations) or [0]
            sorted_warm = sorted(warm_durations) if warm_durations else sorted_all
            global_p50_ms = round(self._percentile_ns(sorted_all, 0.50) / 1_000_000, 3)
            global_p99_ms = round(self._percentile_ns(sorted_all, 0.99) / 1_000_000, 3)
            steady_p99_ms = round(self._percentile_ns(sorted_warm, 0.99) / 1_000_000, 3)

            return {
                "kpis": {
                    "active_endpoints": len(endpoints_out),
                    "shadow_endpoints": sum(1 for e in endpoints_out if e["is_shadow"]),
                    "active_leaks": len(self.list_alerts(service=service)),
                    "incomplete_inspections_total": sum(
                        e["incomplete_inspection_count"] for e in endpoints_out
                    ),
                    "dropped_events_total": self.dropped_events_total,
                    "export_failed_events_total": self.export_failed_events_total,
                    "p50_ms": global_p50_ms,
                    "p99_ms": global_p99_ms,
                    "steady_p99_ms": steady_p99_ms,
                },
                "services": [{"id": s, "request_count": count} for s, count in services.items()],
                "tool_callers": sorted(callers),
                "endpoints": endpoints_out,
            }

    def build_openapi(self, service: str | None = None) -> dict[str, Any]:
        with self._lock:
            paths: dict[str, Any] = {}
            for ep in self.endpoints.values():
                if service and ep.service != service:
                    continue
                path_item = paths.setdefault(ep.route_template, {})
                method_key = ep.http_method.lower()
                if method_key in path_item:
                    continue
                operation: dict[str, Any] = {
                    "summary": f"{ep.http_method} {ep.route_template}",
                    "x-argus-service": ep.service,
                    "responses": {},
                }
                req_content = {
                    media_type: {"schema": acc.schema}
                    for media_type, acc in sorted(ep.request_accumulators.items())
                    if acc.schema
                }
                if req_content:
                    operation["requestBody"] = {"content": req_content}
                for status in sorted(ep.status_codes):
                    resp_obj: dict[str, Any] = {"description": f"Observed HTTP {status}"}
                    resp_content = {
                        media_type: {"schema": acc.schema}
                        for (st, media_type), acc in sorted(ep.response_accumulators.items())
                        if st == status and acc.schema
                    }
                    if resp_content:
                        resp_obj["content"] = resp_content
                    operation["responses"][str(status)] = resp_obj
                path_item[method_key] = operation

            return {
                "openapi": "3.1.0",
                "info": {
                    "title": "Argus Living Contract",
                    "version": "0.1.0",
                    "description": "Auto-synthesized from live in-process Runtime Sensor telemetry.",
                },
                "paths": paths,
            }


def create_collector_app(
    state: CollectorState | None = None,
    *,
    auth_token: str | None = None,
) -> FastAPI:
    store = state or CollectorState()
    expected_token = auth_token if auth_token is not None else (os.environ.get("ARGUS_COLLECTOR_TOKEN") or "").strip()
    app = FastAPI(title="Argus Local Collector", version="0.1.0")
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "::1", "[::1]", "testserver"],
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:4000", "http://127.0.0.1:4000"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_guard(request: Request, call_next: Any) -> Any:
        if request.url.path != "/health":
            if expected_token:
                auth_header = request.headers.get("authorization") or ""
                if not auth_header.startswith("Bearer ") or not hmac.compare_digest(
                    auth_header[7:], expected_token
                ):
                    return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                origin = request.headers.get("origin")
                if origin and origin not in _ALLOWED_ORIGINS:
                    return JSONResponse(status_code=403, content={"detail": "Forbidden origin"})
                sec_fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
                if sec_fetch_site == "cross-site":
                    return JSONResponse(status_code=403, content={"detail": "Forbidden cross-site request"})
                ct = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if request.url.path in {"/v1/telemetry", "/v1/contract"} and ct != "application/json":
                    return JSONResponse(status_code=415, content={"detail": "Unsupported Media Type"})
                if request.url.path == "/v1/reset" and ct and ct != "application/json":
                    return JSONResponse(status_code=415, content={"detail": "Unsupported Media Type"})
        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/telemetry")
    def ingest(batch: TelemetryBatchIn) -> dict[str, int]:
        count = store.ingest_batch(batch)
        return {"ingested": count}

    @app.get("/v1/topology")
    def topology(service: str | None = None) -> dict[str, Any]:
        return store.build_topology(service=service)

    @app.get("/v1/alerts")
    def alerts(service: str | None = None) -> dict[str, Any]:
        return {"alerts": store.list_alerts(service=service)}

    @app.get("/v1/openapi.json")
    def openapi_spec(service: str | None = None) -> dict[str, Any]:
        return store.build_openapi(service=service)

    @app.post("/v1/contract")
    def upload_contract(contract: dict[str, Any]) -> dict[str, str]:
        try:
            store.set_contract(contract)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"status": "contract_loaded"}

    @app.post("/v1/reset")
    def reset() -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    return app


app = create_collector_app()
