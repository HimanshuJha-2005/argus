"""Local Collector stub on 127.0.0.1:4319 ingesting TelemetryEvents and serving argus-ui."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from argus_python.scanners.inspector import PayloadInspector
from argus_python.schema import SchemaAccumulator


class TelemetryBatchIn(BaseModel):
    service: str = "argus-python-service"
    runtime: str = "python-asgi"
    producer_id: str | None = None
    dropped_events_total: int = 0
    export_failed_events_total: int = 0
    events: list[dict[str, Any]] = []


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
    is_shadow: bool = False
    has_drift: bool = False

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
        self._inspector = PayloadInspector()
        self.reset()

    def reset(self) -> None:
        self.endpoints: dict[str, EndpointRecord] = {}
        self.alerts: list[dict[str, Any]] = []
        self._producer_drops: dict[str, int] = {}
        self._producer_export_failures: dict[str, int] = {}
        self.committed_contract: dict[str, Any] | None = None

    @property
    def dropped_events_total(self) -> int:
        return sum(self._producer_drops.values())

    @property
    def export_failed_events_total(self) -> int:
        return sum(self._producer_export_failures.values())

    def set_contract(self, contract: dict[str, Any]) -> None:
        self.committed_contract = contract
        for ep in self.endpoints.values():
            self._evaluate_contract(ep)

    def ingest_batch(self, batch: TelemetryBatchIn) -> int:
        producer_key = batch.producer_id or f"{batch.service}:{batch.runtime}"
        self._producer_drops[producer_key] = max(
            self._producer_drops.get(producer_key, 0),
            max(0, int(batch.dropped_events_total)),
        )
        self._producer_export_failures[producer_key] = max(
            self._producer_export_failures.get(producer_key, 0),
            max(0, int(batch.export_failed_events_total)),
        )
        ingested = 0
        for raw in batch.events:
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
        duration_ns = int(raw.get("duration_nanos") or 0)
        principal_id = str(raw.get("principal_id") or "")
        roles = [str(r) for r in (raw.get("roles") or [])]

        key = f"{service}:{method} {template}"
        ep = self.endpoints.get(key)
        if ep is None:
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
        if principal_id:
            ep.principals.add(principal_id)
        ep.roles.update(roles)
        if path not in ep.sample_paths and len(ep.sample_paths) < 5:
            ep.sample_paths.append(path)

        req_headers = raw.get("request_headers") or {}
        resp_headers = raw.get("response_headers") or {}
        tool_caller = self._detect_tool_caller(req_headers)
        if tool_caller:
            ep.tool_callers.add(tool_caller)

        req_bytes = self._decode_b64(raw.get("request_payload"))
        resp_bytes = self._decode_b64(raw.get("response_payload"))
        payload_truncated = bool(raw.get("payload_truncated", False))

        if req_bytes:
            req_ct = self._extract_media_type(req_headers)
            ep.request_accumulators.setdefault(req_ct, SchemaAccumulator()).observe(
                req_bytes, is_truncated=payload_truncated
            )
        if resp_bytes:
            resp_ct = self._extract_media_type(resp_headers)
            ep.response_accumulators.setdefault((status, resp_ct), SchemaAccumulator()).observe(
                resp_bytes, is_truncated=payload_truncated
            )

        req_report = self._inspector.inspect(req_bytes)
        resp_report = self._inspector.inspect(resp_bytes)

        for source_label, report in (("request", req_report), ("response", resp_report)):
            for finding in report.findings:
                ep.leak_count += 1
                self.alerts.insert(
                    0,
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
                    },
                )
        self.alerts = self.alerts[:200]
        self._evaluate_contract(ep)

    def _evaluate_contract(self, ep: EndpointRecord) -> None:
        if not self.committed_contract:
            ep.is_shadow = False
            ep.has_drift = False
            return
        paths = self.committed_contract.get("paths") or {}
        path_spec = paths.get(ep.route_template)
        if not isinstance(path_spec, dict) or ep.http_method.lower() not in path_spec:
            ep.is_shadow = True
            ep.has_drift = False
            return
        ep.is_shadow = False
        op_spec = path_spec[ep.http_method.lower()]
        declared_statuses = {str(k) for k in (op_spec.get("responses") or {}).keys()}
        observed_statuses = {str(s) for s in ep.status_codes}
        ep.has_drift = bool(declared_statuses and not observed_statuses.issubset(declared_statuses))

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
        try:
            return base64.b64decode(val.encode("ascii"))
        except Exception:
            return val.encode("utf-8", errors="replace")

    def build_topology(self) -> dict[str, Any]:
        services: dict[str, int] = {}
        callers: set[str] = set()
        endpoints_out: list[dict[str, Any]] = []
        all_durations: list[int] = []

        for key, ep in self.endpoints.items():
            services[ep.service] = services.get(ep.service, 0) + ep.request_count
            callers.update(ep.tool_callers)
            sorted_d = sorted(ep.durations_ns) or [0]
            all_durations.extend(sorted_d)
            p50 = sorted_d[len(sorted_d) // 2]
            p99 = sorted_d[int(len(sorted_d) * 0.99)]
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
                    "sample_paths": ep.sample_paths,
                    "request_schema": ep.request_schema,
                    "response_schema": ep.response_schema,
                    "leak_count": ep.leak_count,
                    "is_shadow": ep.is_shadow,
                    "has_drift": ep.has_drift,
                }
            )

        sorted_all = sorted(all_durations) or [0]
        global_p99_ms = round(sorted_all[int(len(sorted_all) * 0.99)] / 1_000_000, 3)

        return {
            "kpis": {
                "active_endpoints": len(endpoints_out),
                "shadow_endpoints": sum(1 for e in endpoints_out if e["is_shadow"]),
                "active_leaks": len(self.alerts),
                "dropped_events_total": self.dropped_events_total,
                "export_failed_events_total": self.export_failed_events_total,
                "p99_ms": global_p99_ms,
            },
            "services": [{"id": s, "request_count": count} for s, count in services.items()],
            "tool_callers": sorted(callers),
            "endpoints": endpoints_out,
        }

    def build_openapi(self) -> dict[str, Any]:
        paths: dict[str, Any] = {}
        for ep in self.endpoints.values():
            path_item = paths.setdefault(ep.route_template, {})
            operation: dict[str, Any] = {
                "summary": f"{ep.http_method} {ep.route_template}",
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
            path_item[ep.http_method.lower()] = operation

        return {
            "openapi": "3.1.0",
            "info": {
                "title": "Argus Living Contract",
                "version": "0.1.0",
                "description": "Auto-synthesized from live in-process Runtime Sensor telemetry.",
            },
            "paths": paths,
        }


def create_collector_app(state: CollectorState | None = None) -> FastAPI:
    store = state or CollectorState()
    app = FastAPI(title="Argus Local Collector", version="0.1.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:4000", "http://127.0.0.1:4000"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/telemetry")
    def ingest(batch: TelemetryBatchIn) -> dict[str, int]:
        count = store.ingest_batch(batch)
        return {"ingested": count}

    @app.get("/v1/topology")
    def topology() -> dict[str, Any]:
        return store.build_topology()

    @app.get("/v1/alerts")
    def alerts() -> dict[str, Any]:
        return {"alerts": store.alerts}

    @app.get("/v1/openapi.json")
    def openapi_spec() -> dict[str, Any]:
        return store.build_openapi()

    @app.post("/v1/contract")
    def upload_contract(contract: dict[str, Any]) -> dict[str, str]:
        store.set_contract(contract)
        return {"status": "contract_loaded"}

    @app.post("/v1/reset")
    def reset() -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    return app


app = create_collector_app()
