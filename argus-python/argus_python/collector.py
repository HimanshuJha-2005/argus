"""Local Collector stub on 127.0.0.1:4319 ingesting TelemetryEvents and serving argus-ui."""

from __future__ import annotations

import base64
import hmac
import json
import math
import os
import queue
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, unquote_plus, urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import ClientDisconnect

from argus_python.config import FRAMEWORK_DOC_PATHS
from argus_python.scanners.inspector import PayloadInspector
from argus_python.scanners.models import InspectionPolicy
from argus_python.schema import SchemaAccumulator, SchemaInferenceResult, infer_schema_observation

MAX_BATCH_EVENTS = 1000
MAX_B64_CHARS = 2_800_000
MAX_ENDPOINTS = 2048
MAX_PRODUCERS = 256
MAX_LABELS_PER_ENDPOINT = 256
MAX_STATUS_CODES_PER_ENDPOINT = 64
MAX_ACCUMULATORS_PER_ENDPOINT = 32
MAX_DURATION_NANOS = 86_400_000_000_000  # 24h in ns; prevents IEEE-754 float OverflowError
MAX_ALERTS = 200
MAX_TOTAL_ALERTS = 2000
MAX_REF_DEPTH = 32
MAX_TELEMETRY_BODY_BYTES = 32 * 1024 * 1024
MAX_CONTRACT_BODY_BYTES = 64 * 1024 * 1024
_MAX_RESET_BODY_BYTES = 64 * 1024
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
    service: str = Field(default="argus-python-service", max_length=128)
    runtime: str = Field(default="python-asgi", max_length=64)
    producer_id: str | None = Field(default=None, max_length=128)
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
    observed_header_names: set[str] = field(default_factory=set)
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
            if acc is not None:
                schema = acc.schema
                if schema:
                    return schema
        return {}

    @property
    def response_schema(self) -> dict[str, Any]:
        ordered = sorted(self.response_accumulators.items())
        for (status, _media), acc in ordered:
            if 200 <= status < 300:
                schema = acc.schema
                if schema:
                    return schema
        for (_status, _media), acc in ordered:
            schema = acc.schema
            if schema:
                return schema
        return {}


class CollectorState:
    """In-memory telemetry store, OpenAPI 3.1 synthesizer, and contract comparator."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._inspector = PayloadInspector()
        self._header_inspector = PayloadInspector(
            InspectionPolicy(scan_secrets=True, scan_pii=True, scan_entropy=False, infer_schema=False)
        )
        self._ingest_queue: queue.Queue[TelemetryBatchIn] = queue.Queue(maxsize=256)
        self._pending_lock = threading.Lock()
        self._pending_cv = threading.Condition(self._pending_lock)
        self._in_flight_batches = 0
        self._worker = threading.Thread(
            target=self._ingest_worker_loop,
            name="argus-collector-ingest",
            daemon=True,
        )
        self._worker.start()
        self.reset()

    def _ingest_worker_loop(self) -> None:
        while True:
            batch = self._ingest_queue.get()
            try:
                self.ingest_batch(batch)
            except Exception:
                pass
            finally:
                self._ingest_queue.task_done()
                with self._pending_lock:
                    self._in_flight_batches = max(0, self._in_flight_batches - 1)
                    if self._in_flight_batches == 0:
                        self._pending_cv.notify_all()

    def flush_pending(self, timeout_seconds: float = 10.0) -> None:
        deadline = time.monotonic() + timeout_seconds
        with self._pending_lock:
            while self._in_flight_batches > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._pending_cv.wait(timeout=rem)

    @staticmethod
    def _is_valid_event_envelope(raw: Any) -> bool:
        if not isinstance(raw, dict):
            return False
        try:
            raw_status = raw.get("response_status")
            if raw_status is not None:
                int(raw_status)
            int(raw.get("duration_nanos") or 0)
        except (TypeError, ValueError, OverflowError):
            return False
        return True

    def enqueue_batch(self, batch: TelemetryBatchIn) -> int:
        valid_events = [raw for raw in batch.events[:MAX_BATCH_EVENTS] if self._is_valid_event_envelope(raw)]
        filtered_batch = TelemetryBatchIn(
            service=batch.service,
            runtime=batch.runtime,
            producer_id=batch.producer_id,
            dropped_events_total=batch.dropped_events_total,
            export_failed_events_total=batch.export_failed_events_total,
            events=valid_events,
        )
        accepted = len(valid_events)
        with self._pending_lock:
            self._in_flight_batches += 1
        try:
            self._ingest_queue.put_nowait(filtered_batch)
            return accepted
        except queue.Full:
            try:
                return self.ingest_batch(filtered_batch)
            finally:
                with self._pending_lock:
                    self._in_flight_batches = max(0, self._in_flight_batches - 1)
                    if self._in_flight_batches == 0:
                        self._pending_cv.notify_all()

    def reset(self) -> None:
        self.flush_pending()
        with self._lock:
            self.endpoints: dict[str, EndpointRecord] = {}
            self.alerts: list[dict[str, Any]] = []
            self._producer_drops: dict[str, int] = {}
            self._producer_export_failures: dict[str, int] = {}
            self._producer_services: dict[str, str] = {}
            self._endpoint_table_drops_total: int = 0
            self._contract_epoch: int = 0
            self._reset_epoch: int = getattr(self, "_reset_epoch", 0) + 1
            self._alert_seq: int = 0
            self.committed_contract: dict[str, Any] | None = None

    @property
    def dropped_events_total(self) -> int:
        with self._lock:
            return sum(self._producer_drops.values())

    @property
    def export_failed_events_total(self) -> int:
        with self._lock:
            return sum(self._producer_export_failures.values())

    @property
    def endpoint_table_drops_total(self) -> int:
        with self._lock:
            return self._endpoint_table_drops_total

    @staticmethod
    def _validate_contract_schema(schema: Any, depth: int = 0) -> None:
        if depth > MAX_REF_DEPTH or not isinstance(schema, dict):
            return
        req = schema.get("required")
        if req is not None:
            if not isinstance(req, list) or not all(isinstance(k, str) for k in req):
                raise ValueError("Schema 'required' must be a list of strings")
        props = schema.get("properties")
        if props is not None:
            if not isinstance(props, dict):
                raise ValueError("Schema 'properties' must be a JSON object")
            for prop_schema in props.values():
                if isinstance(prop_schema, dict):
                    CollectorState._validate_contract_schema(prop_schema, depth + 1)
        items = schema.get("items")
        if isinstance(items, dict):
            CollectorState._validate_contract_schema(items, depth + 1)
        for comb in ("anyOf", "oneOf", "allOf"):
            branches = schema.get(comb)
            if isinstance(branches, list):
                for b in branches:
                    if isinstance(b, dict):
                        CollectorState._validate_contract_schema(b, depth + 1)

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
                    responses = op_spec.get("responses")
                    if responses is not None:
                        if not isinstance(responses, dict):
                            raise ValueError("Operation 'responses' must be a JSON object")
                        for resp_spec in responses.values():
                            if isinstance(resp_spec, dict):
                                content = resp_spec.get("content")
                                if content is not None and not isinstance(content, dict):
                                    raise ValueError("Response 'content' must be a JSON object")
                                if isinstance(content, dict):
                                    for media_entry in content.values():
                                        if isinstance(media_entry, dict) and "schema" in media_entry:
                                            CollectorState._validate_contract_schema(media_entry.get("schema"))
                    req_body = op_spec.get("requestBody")
                    if isinstance(req_body, dict):
                        rb_content = req_body.get("content")
                        if rb_content is not None and not isinstance(rb_content, dict):
                            raise ValueError("requestBody 'content' must be a JSON object")
                        if isinstance(rb_content, dict):
                            for media_entry in rb_content.values():
                                if isinstance(media_entry, dict) and "schema" in media_entry:
                                    CollectorState._validate_contract_schema(media_entry.get("schema"))
        components = contract.get("components")
        if isinstance(components, dict):
            schemas = components.get("schemas")
            if isinstance(schemas, dict):
                for schema in schemas.values():
                    if isinstance(schema, dict):
                        CollectorState._validate_contract_schema(schema)
        return contract

    def _snapshot_endpoint_for_contract(self, ep: EndpointRecord) -> dict[str, Any]:
        return {
            "http_method": ep.http_method,
            "route_template": ep.route_template,
            "status_codes": set(ep.status_codes),
            "observed_headers": set(ep.observed_header_names),
            "request_schemas": {
                media_type: acc.schema
                for media_type, acc in sorted(ep.request_accumulators.items())
            },
            "response_schemas": {
                (st, media_type): acc.schema
                for (st, media_type), acc in sorted(ep.response_accumulators.items())
            },
        }

    def set_contract(self, contract: dict[str, Any]) -> None:
        self.flush_pending()
        validated = self._validate_contract(contract)
        with self._lock:
            self._contract_epoch += 1
            target_epoch = self._contract_epoch
            reset_epoch = self._reset_epoch
            self.committed_contract = validated
            snapshots = [
                (key, self._snapshot_endpoint_for_contract(ep))
                for key, ep in self.endpoints.items()
            ]
        # Evaluate contract drift outside the global lock
        computed: list[tuple[str, bool, bool, list[str]]] = []
        for key, snap in snapshots:
            is_shadow, has_drift, drift_reasons = self._compute_contract_result(validated, snap)
            computed.append((key, is_shadow, has_drift, drift_reasons))
        with self._lock:
            if self._reset_epoch != reset_epoch or self._contract_epoch != target_epoch:
                return
            for key, is_shadow, has_drift, drift_reasons in computed:
                ep = self.endpoints.get(key)
                if ep is not None:
                    ep.is_shadow = is_shadow
                    ep.has_drift = has_drift
                    ep.drift_reasons = drift_reasons

    _METADATA_HEADERS_NO_LOW_PHONE = frozenset(
        {
            "accept",
            "accept-encoding",
            "accept-language",
            "cache-control",
            "connection",
            "content-length",
            "content-type",
            "date",
            "etag",
            "expires",
            "host",
            "if-modified-since",
            "if-none-match",
            "last-modified",
            "pragma",
            "server",
            "user-agent",
            "vary",
            "via",
            "x-powered-by",
        }
    )

    def _inspect_headers(self, headers: dict[str, Any]) -> tuple[Any, ...]:
        if not headers:
            return ()
        regular_lines = []
        metadata_lines = []
        for k, v in headers.items():
            if v is None:
                continue
            val = str(v)
            if not val or val == "[REDACTED]":
                continue
            line = f"{k}: {val}"
            key_norm = str(k).strip().lower()
            if key_norm in self._METADATA_HEADERS_NO_LOW_PHONE or key_norm.startswith("sec-ch-ua"):
                metadata_lines.append(line)
            else:
                regular_lines.append(line)
        findings: list[Any] = []
        if regular_lines:
            findings.extend(self._header_inspector.inspect("\n".join(regular_lines)).findings)
        if metadata_lines:
            for finding in self._header_inspector.inspect("\n".join(metadata_lines)).findings:
                if finding.description == "Phone Number" and finding.severity.value == "LOW":
                    continue
                findings.append(finding)
        return tuple(findings)

    @staticmethod
    def _precompute_schema_observation(
        raw_bytes: bytes,
        report: Any,
        *,
        is_truncated: bool,
        media_type: str = "application/json",
    ) -> SchemaInferenceResult | None:
        if not raw_bytes:
            return None
        if is_truncated or report.inspection_truncated:
            return SchemaInferenceResult(schema={}, status="truncated", truncated=True)
        norm_media = media_type.split(";", 1)[0].strip().lower()
        if norm_media == "application/x-www-form-urlencoded":
            return infer_schema_observation(raw_bytes, media_type=norm_media, is_truncated=is_truncated)
        if report.inferred_schema:
            return SchemaInferenceResult(schema=report.inferred_schema, status="valid_json", truncated=False)
        return None

    def _prepare_event(self, service: str, runtime: str, raw: dict[str, Any]) -> dict[str, Any] | None:
        try:
            method = str(raw.get("http_method") or "GET").upper()[:16]
            template = str(raw.get("route_template") or raw.get("path") or "/unknown")[:512]
            path = str(raw.get("path") or template)[:512]
            raw_status = raw.get("response_status")
            status = 200 if raw_status is None else max(0, min(int(raw_status), 999))
            duration_ns = max(0, min(int(raw.get("duration_nanos") or 0), MAX_DURATION_NANOS))
            principal_id = str(raw.get("principal_id") or "")[:256]
            raw_roles = raw.get("roles")
            roles = [str(r)[:64] for r in raw_roles[:32]] if isinstance(raw_roles, (list, tuple)) else []
            req_headers = raw.get("request_headers") if isinstance(raw.get("request_headers"), dict) else {}
            pre_query_alerts: list[dict[str, Any]] = []
            raw_query_alerts = req_headers.get("x-argus-query-alerts")
            if isinstance(raw_query_alerts, str) and raw_query_alerts:
                req_headers = {k: v for k, v in req_headers.items() if k != "x-argus-query-alerts"}
                try:
                    parsed_q = json.loads(raw_query_alerts)
                    if isinstance(parsed_q, list):
                        pre_query_alerts = [q for q in parsed_q if isinstance(q, dict)]
                except Exception:
                    pass
            resp_headers = raw.get("response_headers") if isinstance(raw.get("response_headers"), dict) else {}
            event_id = str(raw.get("event_id") or "evt")[:128]
        except (TypeError, ValueError, OverflowError):
            return None

        req_bytes, req_b64_trunc = self._decode_b64_checked(raw.get("request_payload"))
        resp_bytes, resp_b64_trunc = self._decode_b64_checked(raw.get("response_payload"))
        payload_truncated = bool(raw.get("payload_truncated", False)) or req_b64_trunc or resp_b64_trunc
        # CPU-intensive scanning runs outside CollectorState._lock
        req_report = self._inspector.inspect(req_bytes)
        resp_report = self._inspector.inspect(resp_bytes)
        req_header_findings = self._inspect_headers(req_headers)
        resp_header_findings = self._inspect_headers(resp_headers)
        query_findings: tuple[Any, ...] = ()
        if "?" in path:
            raw_qs = path.split("?", 1)[1]
            if raw_qs:
                query_findings = self._header_inspector.inspect(unquote_plus(raw_qs)).findings
        req_ct = self._extract_media_type(req_headers)
        resp_ct = self._extract_media_type(resp_headers)
        req_obs = self._precompute_schema_observation(
            req_bytes, req_report, is_truncated=payload_truncated, media_type=req_ct
        )
        resp_obs = self._precompute_schema_observation(
            resp_bytes, resp_report, is_truncated=payload_truncated, media_type=resp_ct
        )
        return {
            "service": service,
            "runtime": runtime,
            "event_id": event_id,
            "timestamp_epoch_ms": raw.get("timestamp_epoch_ms"),
            "method": method,
            "template": template,
            "path": path,
            "status": status,
            "duration_ns": duration_ns,
            "principal_id": principal_id,
            "roles": roles,
            "req_headers": req_headers,
            "resp_headers": resp_headers,
            "req_bytes": req_bytes,
            "resp_bytes": resp_bytes,
            "payload_truncated": payload_truncated,
            "req_report": req_report,
            "resp_report": resp_report,
            "req_header_findings": req_header_findings,
            "resp_header_findings": resp_header_findings,
            "query_findings": query_findings,
            "pre_query_alerts": pre_query_alerts,
            "req_obs": req_obs,
            "resp_obs": resp_obs,
        }

    def ingest_batch(self, batch: TelemetryBatchIn) -> int:
        producer_key = str(batch.producer_id or f"{batch.service}:{batch.runtime}")[:128]
        # Decode and scan payloads outside the global lock
        prepared = [
            item
            for raw in batch.events[:MAX_BATCH_EVENTS]
            if isinstance(raw, dict)
            and (item := self._prepare_event(batch.service, batch.runtime, raw)) is not None
        ]
        with self._lock:
            if producer_key in self._producer_services or len(self._producer_services) < MAX_PRODUCERS:
                self._producer_services[producer_key] = batch.service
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
            for item in prepared:
                self._ingest_prepared(item)
                ingested += 1
            return ingested

    @staticmethod
    def _extract_media_type(headers: dict[str, Any]) -> str:
        for k, v in headers.items():
            if str(k).lower() == "content-type" and v:
                return str(v).split(";", 1)[0].strip().lower()[:128] or "application/json"
        return "application/json"

    def _ingest_prepared(self, item: dict[str, Any]) -> None:
        service = item["service"]
        runtime = item["runtime"]
        method = item["method"]
        template = item["template"]
        path = item["path"]
        status = item["status"]
        duration_ns = item["duration_ns"]
        principal_id = item["principal_id"]
        roles = item["roles"]
        req_headers = item["req_headers"]
        resp_headers = item["resp_headers"]
        req_bytes = item["req_bytes"]
        resp_bytes = item["resp_bytes"]
        payload_truncated = item["payload_truncated"]
        req_report = item["req_report"]
        resp_report = item["resp_report"]

        key = f"{service}:{method} {template}"
        ep = self.endpoints.get(key)
        if ep is None:
            if len(self.endpoints) >= MAX_ENDPOINTS:
                self._endpoint_table_drops_total += 1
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
        if status in ep.status_codes or len(ep.status_codes) < MAX_STATUS_CODES_PER_ENDPOINT:
            ep.status_codes.add(status)
        if principal_id and (principal_id in ep.principals or len(ep.principals) < MAX_LABELS_PER_ENDPOINT):
            ep.principals.add(principal_id)
        for r in roles:
            if r in ep.roles or len(ep.roles) < MAX_LABELS_PER_ENDPOINT:
                ep.roles.add(r)
        if path not in ep.sample_paths and len(ep.sample_paths) < 5:
            ep.sample_paths.append(path)
        for hk in req_headers:
            hk_norm = str(hk).strip().lower()
            if hk_norm and (hk_norm in ep.observed_header_names or len(ep.observed_header_names) < MAX_LABELS_PER_ENDPOINT):
                ep.observed_header_names.add(hk_norm)

        tool_caller = self._detect_tool_caller(req_headers)
        if tool_caller and (tool_caller in ep.tool_callers or len(ep.tool_callers) < MAX_LABELS_PER_ENDPOINT):
            ep.tool_callers.add(tool_caller[:128])

        if req_bytes:
            req_ct = self._extract_media_type(req_headers)
            if req_ct in ep.request_accumulators or len(ep.request_accumulators) < MAX_ACCUMULATORS_PER_ENDPOINT:
                acc = ep.request_accumulators.setdefault(req_ct, SchemaAccumulator())
                if item["req_obs"] is not None:
                    acc.merge_observation(item["req_obs"])
                else:
                    acc.observe(req_bytes, media_type=req_ct, is_truncated=payload_truncated)
        if resp_bytes:
            resp_ct = self._extract_media_type(resp_headers)
            resp_key = (status, resp_ct)
            if resp_key in ep.response_accumulators or len(ep.response_accumulators) < MAX_ACCUMULATORS_PER_ENDPOINT:
                acc = ep.response_accumulators.setdefault(resp_key, SchemaAccumulator())
                if item["resp_obs"] is not None:
                    acc.merge_observation(item["resp_obs"])
                else:
                    acc.observe(resp_bytes, media_type=resp_ct, is_truncated=payload_truncated)

        if payload_truncated or req_report.inspection_truncated or resp_report.inspection_truncated:
            ep.incomplete_inspection_count += 1

        def _emit_findings(source_label: str, findings_seq: Any, *, trunc: bool, suppressed: int) -> None:
            for finding in findings_seq:
                ep.leak_count += 1
                self._alert_seq += 1
                self._insert_alert(
                    {
                        "id": f"{item['event_id']}-{self._alert_seq}",
                        "timestamp_epoch_ms": item["timestamp_epoch_ms"],
                        "service": service,
                        "endpoint": ep.endpoint_key,
                        "category": finding.category.value,
                        "severity": finding.severity.value,
                        "description": f"{finding.description} ({source_label})",
                        "matched_sample": finding.matched_sample,
                        "inspection_truncated": trunc,
                        "findings_suppressed": suppressed,
                    }
                )

        _emit_findings(
            "request",
            req_report.findings,
            trunc=bool(req_report.inspection_truncated or payload_truncated),
            suppressed=req_report.findings_suppressed,
        )
        _emit_findings(
            "response",
            resp_report.findings,
            trunc=bool(resp_report.inspection_truncated or payload_truncated),
            suppressed=resp_report.findings_suppressed,
        )
        _emit_findings("request header", item["req_header_findings"], trunc=False, suppressed=0)
        _emit_findings("response header", item["resp_header_findings"], trunc=False, suppressed=0)
        _emit_findings("query string", item["query_findings"], trunc=False, suppressed=0)
        for q_alert in item.get("pre_query_alerts") or ():
            ep.leak_count += 1
            self._alert_seq += 1
            self._insert_alert(
                {
                    "id": f"{item['event_id']}-{self._alert_seq}",
                    "timestamp_epoch_ms": item["timestamp_epoch_ms"],
                    "service": service,
                    "endpoint": ep.endpoint_key,
                    "category": str(q_alert.get("category") or "SECRET_LEAK"),
                    "severity": str(q_alert.get("severity") or "HIGH"),
                    "description": f"{q_alert.get('description') or 'Secret Leak'} (query string)",
                    "matched_sample": str(q_alert.get("matched_sample") or ""),
                    "inspection_truncated": False,
                    "findings_suppressed": 0,
                }
            )
        self._evaluate_contract(ep)

    def _insert_alert(self, alert: dict[str, Any]) -> None:
        self.alerts.insert(0, alert)
        target_service = alert.get("service")
        service_indices = [
            idx for idx, existing in enumerate(self.alerts) if existing.get("service") == target_service
        ]
        if len(service_indices) > MAX_ALERTS:
            # Evict oldest lowest-severity alert within this service so another service's noise never flushes it.
            drop_idx = service_indices[-1]
            lowest_rank = _ALERT_SEVERITY_RANK.get(str(self.alerts[drop_idx].get("severity", "LOW")), 0)
            for idx in reversed(service_indices):
                r = _ALERT_SEVERITY_RANK.get(str(self.alerts[idx].get("severity", "LOW")), 0)
                if r < lowest_rank:
                    lowest_rank = r
                    drop_idx = idx
                    if lowest_rank == 0:
                        break
            self.alerts.pop(drop_idx)
        while len(self.alerts) > MAX_TOTAL_ALERTS:
            drop_idx = len(self.alerts) - 1
            lowest_rank = _ALERT_SEVERITY_RANK.get(str(self.alerts[drop_idx].get("severity", "LOW")), 0)
            for idx in range(len(self.alerts) - 1, -1, -1):
                r = _ALERT_SEVERITY_RANK.get(str(self.alerts[idx].get("severity", "LOW")), 0)
                if r < lowest_rank:
                    lowest_rank = r
                    drop_idx = idx
                    if lowest_rank == 0:
                        break
            self.alerts.pop(drop_idx)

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

    @staticmethod
    def _normalize_param_route(route_template: str) -> str:
        parts = route_template.split("/")
        return "/".join("{}" if (p.startswith("{") and p.endswith("}")) else p for p in parts)

    @classmethod
    def _resolve_path_spec(cls, contract: dict[str, Any], route_template: str) -> dict[str, Any] | None:
        paths = contract.get("paths") or {}
        direct = paths.get(route_template)
        if isinstance(direct, dict):
            return direct
        prefixes = sorted(cls._contract_base_prefixes(contract), key=len, reverse=True)
        for prefix in prefixes:
            if route_template == prefix:
                cand = paths.get("/")
                if isinstance(cand, dict):
                    return cand
            elif route_template.startswith(prefix + "/"):
                stripped = route_template[len(prefix):]
                candidate = paths.get(stripped)
                if isinstance(candidate, dict):
                    return candidate
        norm_target = cls._normalize_param_route(route_template)
        for raw_path, raw_spec in paths.items():
            if isinstance(raw_path, str) and isinstance(raw_spec, dict):
                if cls._normalize_param_route(raw_path) == norm_target:
                    return raw_spec
        return None

    @staticmethod
    def _resolve_schema(contract: dict[str, Any], schema: Any, seen_refs: frozenset[str] = frozenset()) -> dict[str, Any]:
        resolved, _ = CollectorState._resolve_schema_with_refs(contract, schema, seen_refs)
        return resolved

    @staticmethod
    def _resolve_schema_with_refs(
        contract: dict[str, Any],
        schema: Any,
        seen_refs: frozenset[str] = frozenset(),
    ) -> tuple[dict[str, Any], frozenset[str]]:
        if not isinstance(schema, dict):
            return {}, seen_refs
        cur: dict[str, Any] = schema
        # Only track direct alias chains within this node so multi-hop structural recursion
        # (e.g. Node -> next -> Node) validates cleanly up to MAX_REF_DEPTH.
        chain_seen: set[str] = set()
        for _ in range(MAX_REF_DEPTH):
            ref = cur.get("$ref")
            if not (isinstance(ref, str) and ref.startswith("#/") and ref not in chain_seen):
                return cur, seen_refs
            target: Any = contract
            for part in ref[2:].split("/"):
                unescaped = unquote(part.replace("~1", "/").replace("~0", "~"))
                if isinstance(target, dict) and unescaped in target:
                    target = target[unescaped]
                else:
                    target = None
                    break
            if not isinstance(target, dict):
                return cur, seen_refs
            siblings = {k: v for k, v in cur.items() if k != "$ref"}
            chain_seen.add(ref)
            cur = {**target, **siblings} if siblings else target
        return cur, seen_refs

    @classmethod
    def _merge_all_of_schema(
        cls, contract: dict[str, Any], branches: list[Any], seen_refs: frozenset[str], depth: int
    ) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        props: dict[str, Any] = {}
        req: list[str] = []
        types: set[str] = set()
        nullable = False
        for branch in branches:
            resolved, child_refs = cls._resolve_schema_with_refs(contract, branch, seen_refs)
            if not resolved:
                continue
            if "allOf" in resolved and isinstance(resolved["allOf"], list) and depth < MAX_REF_DEPTH:
                resolved = cls._merge_all_of_schema(contract, resolved["allOf"], child_refs, depth + 1)
            b_types = cls._schema_types(contract, resolved, child_refs, depth + 1)
            if b_types:
                types = b_types if not types else (types & b_types or types | b_types)
            if resolved.get("nullable") is True:
                nullable = True
            if isinstance(resolved.get("properties"), dict):
                props.update(resolved["properties"])
            if isinstance(resolved.get("required"), list):
                for item in resolved["required"]:
                    if isinstance(item, str) and item not in req:
                        req.append(item)
            if "additionalProperties" in resolved:
                merged["additionalProperties"] = resolved["additionalProperties"]
            if "items" in resolved:
                merged["items"] = resolved["items"]
        if types:
            merged["type"] = sorted(types) if len(types) > 1 else next(iter(types))
        if nullable:
            merged["nullable"] = True
        if props:
            merged["properties"] = props
        if req:
            merged["required"] = req
        return merged

    @staticmethod
    def _value_json_type(value: Any) -> str:
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer"
        if isinstance(value, float):
            return "number"
        if value is None:
            return "null"
        if isinstance(value, dict):
            return "object"
        if isinstance(value, list):
            return "array"
        return "string"

    @classmethod
    def _schema_types(
        cls,
        contract: dict[str, Any] | None,
        schema: dict[str, Any],
        seen_refs: frozenset[str] = frozenset(),
        depth: int = 0,
    ) -> set[str]:
        if depth > MAX_REF_DEPTH or not isinstance(schema, dict):
            return set()
        resolved, next_refs = (
            cls._resolve_schema_with_refs(contract, schema, seen_refs)
            if contract is not None
            else (schema, seen_refs)
        )
        raw_type = resolved.get("type")
        types: set[str] = set()
        if isinstance(raw_type, str):
            types.add(raw_type)
        elif isinstance(raw_type, list):
            types.update(str(t) for t in raw_type)
        if not types:
            if "const" in resolved:
                types.add(cls._value_json_type(resolved["const"]))
            elif isinstance(resolved.get("enum"), list) and resolved["enum"]:
                types.update(cls._value_json_type(v) for v in resolved["enum"])
        if resolved.get("nullable") is True:
            types.add("null")
        for comb in ("anyOf", "oneOf"):
            branches = resolved.get(comb)
            if isinstance(branches, list):
                for branch in branches:
                    if isinstance(branch, dict):
                        types.update(cls._schema_types(contract, branch, next_refs, depth + 1))
        if contract is not None and isinstance(resolved.get("allOf"), list):
            for branch in resolved["allOf"]:
                if isinstance(branch, dict):
                    types.update(cls._schema_types(contract, branch, next_refs, depth + 1))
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
        depth: int = 0,
    ) -> list[str]:
        if depth > MAX_REF_DEPTH:
            return []
        dec, next_refs = cls._resolve_schema_with_refs(contract, declared, seen_refs)
        obs = observed if isinstance(observed, dict) else {}
        if not dec or not obs:
            return []

        if isinstance(dec.get("allOf"), list):
            merged_dec = cls._merge_all_of_schema(contract, dec["allOf"], next_refs, depth + 1)
            for k, v in dec.items():
                if k != "allOf" and k not in merged_dec:
                    merged_dec[k] = v
            dec = merged_dec

        # Traverse observed anyOf branches so mixed-type observations cannot clear drift
        obs_any_of = obs.get("anyOf")
        if isinstance(obs_any_of, list) and not obs.get("type"):
            reasons: list[str] = []
            for branch in obs_any_of:
                if isinstance(branch, dict):
                    reasons.extend(
                        cls._find_schema_drift(
                            contract, dec, branch, path=path, seen_refs=next_refs, depth=depth + 1
                        )
                    )
            return list(dict.fromkeys(reasons))

        for comb in ("anyOf", "oneOf"):
            branches = dec.get(comb)
            if isinstance(branches, list) and branches and not dec.get("properties") and not dec.get("items"):
                branch_failures: list[list[str]] = []
                for branch in branches:
                    if not isinstance(branch, dict):
                        continue
                    b_reasons = cls._find_schema_drift(
                        contract, branch, obs, path=path, seen_refs=next_refs, depth=depth + 1
                    )
                    if not b_reasons:
                        return []
                    branch_failures.append(b_reasons)
                dec_types = cls._schema_types(contract, dec, next_refs, depth + 1)
                obs_types = cls._schema_types(None, obs, next_refs, depth + 1)
                loc = path or "<root>"
                if dec_types and obs_types and not obs_types.issubset(dec_types | ({"integer"} if "number" in dec_types else set())):
                    return [f"type mismatch at '{loc}': declared {sorted(dec_types)}, observed {sorted(obs_types)}"]
                return branch_failures[0] if branch_failures else []

        reasons = []
        dec_types = cls._schema_types(contract, dec, next_refs, depth + 1)
        obs_types = cls._schema_types(None, obs, next_refs, depth + 1)
        if dec_types and obs_types:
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
            pattern_props = dec.get("patternProperties")
            compiled_patterns: list[tuple[re.Pattern[str], Any]] = []
            if isinstance(pattern_props, dict):
                for pat_raw, pat_schema in pattern_props.items():
                    if isinstance(pat_raw, str) and isinstance(pat_schema, dict):
                        try:
                            compiled_patterns.append((re.compile(pat_raw), pat_schema))
                        except re.error:
                            continue
            if isinstance(obs_props, dict) and (isinstance(dec_props, dict) or compiled_patterns):
                safe_dec_props = dec_props if isinstance(dec_props, dict) else {}
                raw_ap = dec.get("additionalProperties")
                allow_extra = bool(raw_ap) or (isinstance(raw_ap, dict) and len(raw_ap) == 0)
                for key, obs_child in sorted(obs_props.items()):
                    child_loc = f"{path}.{key}" if path else key
                    if key in safe_dec_props:
                        reasons.extend(
                            cls._find_schema_drift(
                                contract,
                                safe_dec_props[key],
                                obs_child,
                                path=child_loc,
                                seen_refs=next_refs,
                                depth=depth + 1,
                            )
                        )
                        continue
                    matched_pat = False
                    for pat_re, pat_schema in compiled_patterns:
                        if pat_re.search(key):
                            matched_pat = True
                            reasons.extend(
                                cls._find_schema_drift(
                                    contract,
                                    pat_schema,
                                    obs_child,
                                    path=child_loc,
                                    seen_refs=next_refs,
                                    depth=depth + 1,
                                )
                            )
                    if matched_pat:
                        continue
                    if not allow_extra:
                        reasons.append(f"undocumented property '{child_loc}'")
                    elif isinstance(raw_ap, dict) and raw_ap:
                        reasons.extend(
                            cls._find_schema_drift(
                                contract, raw_ap, obs_child, path=child_loc, seen_refs=next_refs, depth=depth + 1
                            )
                        )
                req_list = dec.get("required")
                if isinstance(req_list, list):
                    for req_key in req_list:
                        if isinstance(req_key, str) and req_key not in obs_props:
                            field_loc = f"{path}.{req_key}" if path else req_key
                            reasons.append(f"missing required property '{field_loc}'")

        if "array" in dec_types and "array" in obs_types and "items" in obs:
            item_loc = f"{path}[]" if path else "[]"
            if "items" in dec:
                reasons.extend(
                    cls._find_schema_drift(
                        contract, dec["items"], obs["items"], path=item_loc, seen_refs=next_refs, depth=depth + 1
                    )
                )
            elif isinstance(dec.get("prefixItems"), list) and dec["prefixItems"]:
                prefix_list = [p for p in dec["prefixItems"] if isinstance(p, dict)]
                if prefix_list:
                    reasons.extend(
                        cls._find_schema_drift(
                            contract,
                            {"anyOf": prefix_list},
                            obs["items"],
                            path=item_loc,
                            seen_refs=next_refs,
                            depth=depth + 1,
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

    @classmethod
    def _compute_contract_result(
        cls,
        contract: dict[str, Any] | None,
        snap: dict[str, Any],
    ) -> tuple[bool, bool, list[str]]:
        if not contract:
            return False, False, []
        if snap["http_method"] == "GET" and snap["route_template"] in FRAMEWORK_DOC_PATHS:
            return False, False, []
        path_spec = cls._resolve_path_spec(contract, snap["route_template"])
        method_key = snap["http_method"].lower()
        if not isinstance(path_spec, dict) or method_key not in path_spec:
            return True, False, []
        op_spec = path_spec[method_key]
        if not isinstance(op_spec, dict):
            return False, False, []
        raw_responses = op_spec.get("responses")
        responses_spec = raw_responses if isinstance(raw_responses, dict) else {}
        declared_statuses = {str(k) for k in responses_spec.keys()}
        observed_statuses = {str(s) for s in snap["status_codes"]}

        reasons: list[str] = []
        observed_headers = snap.get("observed_headers") or set()
        raw_params: list[Any] = []
        if isinstance(path_spec.get("parameters"), list):
            raw_params.extend(path_spec["parameters"])
        if isinstance(op_spec.get("parameters"), list):
            raw_params.extend(op_spec["parameters"])
        for raw_param in raw_params:
            param = cls._resolve_schema(contract, raw_param) if isinstance(raw_param, dict) else {}
            if not param or not param.get("required"):
                continue
            p_in = str(param.get("in") or "").lower()
            p_name = str(param.get("name") or "")
            if p_in == "header" and p_name and p_name.lower() not in observed_headers:
                reasons.append(f"missing required header parameter '{p_name}'")

        req_body_spec = op_spec.get("requestBody")
        req_schemas: dict[str, dict[str, Any]] = snap["request_schemas"]
        if isinstance(req_body_spec, dict) and req_schemas:
            resolved_rb = cls._resolve_schema(contract, req_body_spec)
            req_content = resolved_rb.get("content")
            if isinstance(req_content, dict) and req_content:
                for media_type, schema in req_schemas.items():
                    media_entry = cls._media_spec_matches(req_content, media_type)
                    if media_entry is None:
                        reasons.append(f"requestBody: undeclared media type '{media_type}'")
                        continue
                    if schema and isinstance(media_entry.get("schema"), dict):
                        for detail in cls._find_schema_drift(contract, media_entry["schema"], schema):
                            reasons.append(f"requestBody: {detail}")

        if declared_statuses and "default" not in declared_statuses:
            undeclared = []
            for st in observed_statuses:
                st_range = f"{int(st) // 100}XX" if st.isdigit() and len(st) == 3 else ""
                if st not in declared_statuses and st_range not in declared_statuses:
                    undeclared.append(st)
            undeclared.sort()
            if undeclared:
                reasons.append(f"undeclared HTTP status(es): {', '.join(undeclared)}")

        for (status, media_type), schema in snap["response_schemas"].items():
            st_str = str(status)
            st_range = f"{status // 100}XX" if 100 <= status <= 599 else ""
            raw_resp_spec = responses_spec.get(st_str) or responses_spec.get(st_range) or responses_spec.get("default")
            if not isinstance(raw_resp_spec, dict):
                continue
            resp_spec, resp_refs = cls._resolve_schema_with_refs(contract, raw_resp_spec)
            declared_content = resp_spec.get("content")
            if not isinstance(declared_content, dict) or not declared_content:
                continue
            media_entry = cls._media_spec_matches(declared_content, media_type)
            if media_entry is None:
                reasons.append(f"HTTP {status}: undeclared media type '{media_type}'")
                continue
            if schema and isinstance(media_entry.get("schema"), dict):
                for detail in cls._find_schema_drift(
                    contract, media_entry["schema"], schema, seen_refs=resp_refs
                ):
                    reasons.append(f"HTTP {status}: {detail}")

        deduped = list(dict.fromkeys(reasons))[:20]
        return False, bool(deduped), deduped

    def _evaluate_contract(self, ep: EndpointRecord) -> None:
        if not self.committed_contract:
            ep.is_shadow = False
            ep.has_drift = False
            ep.drift_reasons = []
            return
        snap = self._snapshot_endpoint_for_contract(ep)
        ep.is_shadow, ep.has_drift, ep.drift_reasons = self._compute_contract_result(self.committed_contract, snap)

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
    def _decode_b64_checked(val: Any) -> tuple[bytes, bool]:
        if not val or not isinstance(val, str):
            return b"", False
        was_capped = len(val) > MAX_B64_CHARS
        usable = MAX_B64_CHARS - (MAX_B64_CHARS % 4)
        bounded = val[:usable] if was_capped else val
        try:
            return base64.b64decode(bounded.encode("ascii"), validate=True), was_capped
        except Exception:
            return bounded.encode("utf-8", errors="replace"), was_capped

    @staticmethod
    def _decode_b64(val: Any) -> bytes:
        decoded, _ = CollectorState._decode_b64_checked(val)
        return decoded

    @staticmethod
    def _percentile_ns(sorted_vals: list[int], quantile: float) -> int:
        if not sorted_vals:
            return 0
        idx = min(len(sorted_vals) - 1, max(0, math.ceil(quantile * len(sorted_vals)) - 1))
        return sorted_vals[idx]

    def list_alerts(self, service: str | None = None) -> list[dict[str, Any]]:
        self.flush_pending()
        with self._lock:
            if not service:
                return list(self.alerts)
            return [a for a in self.alerts if a.get("service") == service]

    def build_topology(self, service: str | None = None) -> dict[str, Any]:
        self.flush_pending()
        with self._lock:
            if not service:
                dropped_total = sum(self._producer_drops.values())
                export_failed_total = sum(self._producer_export_failures.values())
                active_leaks = len(self.alerts)
            else:
                dropped_total = sum(
                    cnt for prod, cnt in self._producer_drops.items()
                    if self._producer_services.get(prod) == service
                )
                export_failed_total = sum(
                    cnt for prod, cnt in self._producer_export_failures.items()
                    if self._producer_services.get(prod) == service
                )
                active_leaks = sum(1 for a in self.alerts if a.get("service") == service)
            endpoint_table_drops = self._endpoint_table_drops_total
            snapshots = [
                (
                    key,
                    ep.service,
                    ep.runtime,
                    ep.http_method,
                    ep.route_template,
                    ep.endpoint_key,
                    ep.request_count,
                    list(ep.durations_ns),
                    sorted(ep.status_codes),
                    sorted(ep.principals),
                    sorted(ep.roles),
                    sorted(ep.tool_callers),
                    list(ep.sample_paths),
                    ep.request_schema,
                    ep.response_schema,
                    ep.leak_count,
                    ep.incomplete_inspection_count,
                    ep.is_shadow,
                    ep.has_drift,
                    list(ep.drift_reasons),
                )
                for key, ep in self.endpoints.items()
                if not service or ep.service == service
            ]

        services: dict[str, int] = {}
        callers: set[str] = set()
        endpoints_out: list[dict[str, Any]] = []
        all_durations: list[int] = []
        warm_durations: list[int] = []

        for (
            key,
            ep_service,
            ep_runtime,
            ep_method,
            ep_template,
            ep_key,
            ep_req_count,
            ep_durations,
            ep_statuses,
            ep_principals,
            ep_roles,
            ep_tool_callers,
            ep_sample_paths,
            ep_req_schema,
            ep_resp_schema,
            ep_leak_count,
            ep_incomplete_count,
            ep_is_shadow,
            ep_has_drift,
            ep_drift_reasons,
        ) in snapshots:
            services[ep_service] = services.get(ep_service, 0) + ep_req_count
            callers.update(ep_tool_callers)
            sorted_d = sorted(ep_durations) or [0]
            all_durations.extend(sorted_d)
            if len(ep_durations) > 1:
                warm_durations.extend(ep_durations[1:])
            p50 = self._percentile_ns(sorted_d, 0.50)
            p99 = self._percentile_ns(sorted_d, 0.99)
            endpoints_out.append(
                {
                    "id": key,
                    "service": ep_service,
                    "runtime": ep_runtime,
                    "http_method": ep_method,
                    "route_template": ep_template,
                    "endpoint": ep_key,
                    "request_count": ep_req_count,
                    "p50_ms": round(p50 / 1_000_000, 3),
                    "p99_ms": round(p99 / 1_000_000, 3),
                    "status_codes": ep_statuses,
                    "principals": ep_principals,
                    "roles": ep_roles,
                    "tool_callers": ep_tool_callers,
                    "tool_caller_attribution": "self-reported",
                    "sample_paths": ep_sample_paths,
                    "request_schema": ep_req_schema,
                    "response_schema": ep_resp_schema,
                    "leak_count": ep_leak_count,
                    "incomplete_inspection_count": ep_incomplete_count,
                    "is_shadow": ep_is_shadow,
                    "has_drift": ep_has_drift,
                    "drift_reasons": ep_drift_reasons,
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
                "active_leaks": active_leaks,
                "incomplete_inspections_total": sum(
                    e["incomplete_inspection_count"] for e in endpoints_out
                ),
                "dropped_events_total": dropped_total,
                "export_failed_events_total": export_failed_total,
                "endpoint_table_drops_total": endpoint_table_drops,
                "p50_ms": global_p50_ms,
                "p99_ms": global_p99_ms,
                "steady_p99_ms": steady_p99_ms,
            },
            "services": [{"id": s, "request_count": count} for s, count in services.items()],
            "tool_callers": sorted(callers),
            "endpoints": endpoints_out,
        }

    def build_openapi(self, service: str | None = None) -> dict[str, Any]:
        self.flush_pending()
        with self._lock:
            snapshots = [
                (
                    ep.service,
                    ep.http_method,
                    ep.route_template,
                    sorted(ep.status_codes),
                    {mt: acc.schema for mt, acc in sorted(ep.request_accumulators.items())},
                    {(st, mt): acc.schema for (st, mt), acc in sorted(ep.response_accumulators.items())},
                )
                for ep in self.endpoints.values()
                if not service or ep.service == service
            ]

        paths: dict[str, Any] = {}
        for ep_service, ep_method, ep_template, statuses, req_schemas, resp_schemas in snapshots:
            path_item = paths.setdefault(ep_template, {})
            method_key = ep_method.lower()
            operation = path_item.get(method_key)
            if operation is None:
                operation = {
                    "summary": f"{ep_method} {ep_template}",
                    "x-argus-service": ep_service,
                    "responses": {},
                }
                path_item[method_key] = operation
            elif operation.get("x-argus-service") != ep_service:
                services_list = operation.setdefault("x-argus-services", [operation.get("x-argus-service")])
                if ep_service not in services_list:
                    services_list.append(ep_service)
            req_content = {
                media_type: {"schema": schema}
                for media_type, schema in req_schemas.items()
                if schema
            }
            if req_content:
                existing_rc = operation.setdefault("requestBody", {}).setdefault("content", {})
                for mt, entry in req_content.items():
                    existing_rc.setdefault(mt, entry)
            by_status: dict[int, dict[str, Any]] = {}
            for (st, media_type), schema in resp_schemas.items():
                if schema:
                    by_status.setdefault(st, {})[media_type] = {"schema": schema}
            for status in statuses:
                resp_obj: dict[str, Any] = operation["responses"].setdefault(
                    str(status), {"description": f"Observed HTTP {status}"}
                )
                resp_content = by_status.get(status)
                if resp_content:
                    existing_c = resp_obj.setdefault("content", {})
                    for mt, entry in resp_content.items():
                        existing_c.setdefault(mt, entry)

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
    app = FastAPI(title="Argus Local Collector", version="0.1.1")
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
        if request.url.path != "/health" and request.method != "OPTIONS":
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
            if sec_fetch_site == "cross-site":
                return JSONResponse(status_code=403, content={"detail": "Forbidden cross-site request"})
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
                ct = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if request.url.path in {"/v1/telemetry", "/v1/contract"} and ct != "application/json":
                    return JSONResponse(status_code=415, content={"detail": "Unsupported Media Type"})
                if request.url.path == "/v1/reset" and ct and ct != "application/json":
                    return JSONResponse(status_code=415, content={"detail": "Unsupported Media Type"})
                max_body = (
                    MAX_TELEMETRY_BODY_BYTES
                    if request.url.path == "/v1/telemetry"
                    else MAX_CONTRACT_BODY_BYTES
                    if request.url.path == "/v1/contract"
                    else _MAX_RESET_BODY_BYTES
                    if request.url.path == "/v1/reset"
                    else 0
                )
                if max_body > 0:
                    cl_header = request.headers.get("content-length")
                    if cl_header is not None:
                        try:
                            if int(cl_header) > max_body:
                                return JSONResponse(status_code=413, content={"detail": "Payload Too Large"})
                        except ValueError:
                            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
                    # Streaming byte cap when Content-Length is missing or spoofed
                    total_bytes = 0
                    chunks: list[bytes] = []
                    try:
                        async for chunk in request.stream():
                            total_bytes += len(chunk)
                            if total_bytes > max_body:
                                return JSONResponse(status_code=413, content={"detail": "Payload Too Large"})
                            chunks.append(chunk)
                    except ClientDisconnect:
                        return JSONResponse(status_code=499, content={"detail": "Client Closed Request"})
                    raw_body = b"".join(chunks)
                    if b"NaN" in raw_body or b"Infinity" in raw_body:
                        try:
                            json.loads(
                                raw_body.decode("utf-8"),
                                parse_constant=lambda c: (_ for _ in ()).throw(
                                    ValueError(f"Non-standard JSON constant not allowed: {c}")
                                ),
                            )
                        except (ValueError, UnicodeDecodeError) as exc:
                            return JSONResponse(status_code=422, content={"detail": str(exc)})
                    request._body = raw_body
        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/telemetry")
    def ingest(batch: TelemetryBatchIn) -> dict[str, int]:
        count = store.enqueue_batch(batch)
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
        except (ValueError, RecursionError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"status": "contract_loaded"}

    @app.post("/v1/reset")
    def reset() -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    return app


app = create_collector_app()
