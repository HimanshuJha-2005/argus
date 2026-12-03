"""Unified PayloadInspector combining secret rules, PII rules, entropy, and schema inference."""

from __future__ import annotations

import json
from typing import Any

from argus_python.scanners.entropy import scan_high_entropy
from argus_python.scanners.models import FindingCategory, InspectionReport, SecurityFinding, Severity
from argus_python.scanners.pii import scan_pii
from argus_python.scanners.secrets import scan_secrets


def _to_openapi_schema(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return {
            "type": "object",
            "properties": {str(k): _to_openapi_schema(v) for k, v in value.items()},
        }
    if isinstance(value, list):
        item_schema = _to_openapi_schema(value[0]) if value else {"type": "string"}
        return {"type": "array", "items": item_schema}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if value is None:
        return {"type": "null"}
    return {"type": "string"}


def infer_json_schema(payload_text: str) -> dict[str, Any]:
    if not payload_text.strip():
        return {}
    try:
        parsed = json.loads(payload_text)
        return _to_openapi_schema(parsed)
    except Exception:
        return {"type": "string"}


class PayloadInspector:
    """Deep module inspecting transaction payloads for Secrets, PII, and JSON structure."""

    def inspect(self, payload_bytes: bytes | None) -> InspectionReport:
        if not payload_bytes:
            return InspectionReport(has_leaks=False, findings=(), inferred_schema={})

        text = payload_bytes.decode("utf-8", errors="replace")
        findings: list[SecurityFinding] = []
        findings.extend(scan_secrets(text))
        findings.extend(scan_pii(text))

        # Run entropy scan only for tokens not already flagged by deterministic secret rules
        known_samples = {f.matched_sample for f in findings}
        for entropy_finding in scan_high_entropy(text):
            if entropy_finding.matched_sample not in known_samples:
                findings.append(entropy_finding)

        schema = infer_json_schema(text)
        return InspectionReport(
            has_leaks=bool(findings),
            findings=tuple(findings),
            inferred_schema=schema,
        )


__all__ = ["FindingCategory", "InspectionReport", "PayloadInspector", "SecurityFinding", "Severity"]
