"""Unified PayloadInspector combining secret rules, PII rules, entropy, and schema inference."""

from __future__ import annotations

from argus_python.scanners.entropy import iter_entropy_matches
from argus_python.scanners.models import (
    FindingCategory,
    InspectionPolicy,
    InspectionReport,
    SecurityFinding,
    Severity,
)
from argus_python.scanners.pii import iter_pii_matches
from argus_python.scanners.secrets import iter_secret_matches
from argus_python.schema import infer_json_schema, infer_schema_observation


class PayloadInspector:
    """Deep module inspecting transaction payloads for Secrets, PII, and JSON structure."""

    def __init__(self, policy: InspectionPolicy | None = None) -> None:
        self.policy = policy or InspectionPolicy()

    def inspect(self, payload_bytes: bytes | bytearray | memoryview | str | None) -> InspectionReport:
        if not payload_bytes:
            return InspectionReport(has_leaks=False, findings=(), inferred_schema={})

        if isinstance(payload_bytes, str):
            raw_bytes = payload_bytes.encode("utf-8", errors="replace")
        else:
            raw_bytes = bytes(payload_bytes)

        if not raw_bytes:
            return InspectionReport(has_leaks=False, findings=(), inferred_schema={})

        max_bytes = max(1, self.policy.max_inspect_bytes)
        inspection_truncated = len(raw_bytes) > max_bytes
        bounded_bytes = raw_bytes[:max_bytes] if inspection_truncated else raw_bytes
        text = bounded_bytes.decode("utf-8", errors="replace")

        findings: list[SecurityFinding] = []
        occupied_spans: list[tuple[int, int]] = []
        seen_keys: set[tuple[FindingCategory, str, str]] = set()
        suppressed = 0

        def _accept(start: int, end: int, finding: SecurityFinding) -> None:
            nonlocal suppressed
            occupied_spans.append((start, end))
            if self.policy.deduplicate:
                key = (finding.category, finding.description, finding.matched_sample)
                if key in seen_keys:
                    suppressed += 1
                    return
                seen_keys.add(key)
            if len(findings) >= self.policy.max_findings:
                suppressed += 1
                return
            findings.append(finding)

        if self.policy.scan_secrets:
            for start, end, finding in iter_secret_matches(text):
                _accept(start, end, finding)

        if self.policy.scan_pii:
            for start, end, finding in iter_pii_matches(text, excluded_spans=occupied_spans):
                _accept(start, end, finding)

        if self.policy.scan_entropy:
            for start, end, finding in iter_entropy_matches(
                text,
                min_entropy=self.policy.min_entropy,
                excluded_spans=occupied_spans,
            ):
                _accept(start, end, finding)

        schema: dict[str, object] = {}
        if self.policy.infer_schema:
            observation = infer_schema_observation(
                text,
                max_depth=self.policy.max_schema_depth,
                max_bytes=max_bytes,
                is_truncated=inspection_truncated,
            )
            inspection_truncated |= observation.truncated
            schema = {} if observation.truncated else observation.schema

        return InspectionReport(
            has_leaks=bool(findings),
            findings=tuple(findings),
            inferred_schema=schema,
            inspection_truncated=inspection_truncated or suppressed > 0,
            findings_suppressed=suppressed,
        )


__all__ = [
    "FindingCategory",
    "InspectionPolicy",
    "InspectionReport",
    "PayloadInspector",
    "SecurityFinding",
    "Severity",
    "infer_json_schema",
]
