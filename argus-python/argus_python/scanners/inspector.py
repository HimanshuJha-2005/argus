"""Unified PayloadInspector combining secret rules, PII rules, entropy, and schema inference."""

from __future__ import annotations

import json
import re
from collections import deque
from urllib.parse import unquote_plus

from argus_python.scanners.entropy import iter_entropy_matches
from argus_python.scanners.models import (
    FindingCategory,
    InspectionPolicy,
    InspectionReport,
    SecurityFinding,
    Severity,
    insert_span_sorted,
)
from argus_python.scanners.pii import iter_pii_matches
from argus_python.scanners.secrets import iter_secret_matches
from argus_python.schema import infer_json_schema, infer_schema_observation

_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _unescape_raw_unicode(text: str) -> str:
    return _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


def _iter_json_strings(node: object, max_strings: int = 16384) -> tuple[list[str], bool]:
    """Iteratively extracts string keys and values via BFS without recursion.

    Returns (strings, truncated). Handles tuples produced by object_pairs_hook so
    duplicate object keys cannot hide earlier escaped values.
    """
    out: list[str] = []
    queue: deque[object] = deque([node])
    truncated = False
    while queue:
        if len(out) >= max_strings:
            truncated = True
            break
        cur = queue.popleft()
        if isinstance(cur, str):
            if cur:
                out.append(cur)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and k:
                    if len(out) >= max_strings:
                        truncated = True
                        break
                    out.append(k)
                queue.append(v)
        elif isinstance(cur, (list, tuple)):
            queue.extend(cur)
    return out, truncated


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
        text = bounded_bytes.decode("utf-8-sig", errors="replace")
        if text.startswith("\ufeff"):
            text = text[1:]

        findings: list[SecurityFinding] = []
        occupied_spans: list[tuple[int, int]] = []
        seen_keys: set[tuple[FindingCategory, str, str]] = set()
        dedup_suppressed = 0
        cap_suppressed = 0

        def _accept(start: int, end: int, finding: SecurityFinding, *, record_span: bool = True) -> None:
            nonlocal dedup_suppressed, cap_suppressed
            if self.policy.deduplicate:
                key = (finding.category, finding.description, finding.matched_sample)
                if key in seen_keys:
                    if record_span and start >= 0 and end > start:
                        insert_span_sorted(occupied_spans, start, end)
                    dedup_suppressed += 1
                    return
                seen_keys.add(key)
            if len(findings) >= self.policy.max_findings:
                new_rank = _SEVERITY_RANK[finding.severity]
                lowest_idx = -1
                lowest_rank = new_rank
                for idx, existing in enumerate(findings):
                    r = _SEVERITY_RANK[existing.severity]
                    if r < lowest_rank:
                        lowest_rank = r
                        lowest_idx = idx
                cap_suppressed += 1
                if lowest_idx >= 0:
                    findings[lowest_idx] = finding
                return
            if record_span and start >= 0 and end > start:
                insert_span_sorted(occupied_spans, start, end)
            findings.append(finding)

        def _scan_text(target_text: str, *, record_spans: bool) -> None:
            local_spans = occupied_spans if record_spans else []
            if self.policy.scan_secrets:
                for start, end, finding in iter_secret_matches(target_text):
                    _accept(start, end, finding, record_span=record_spans)

            if self.policy.scan_pii:
                for start, end, finding in iter_pii_matches(target_text, excluded_spans=local_spans):
                    _accept(start, end, finding, record_span=record_spans)

            if self.policy.scan_entropy:
                for start, end, finding in iter_entropy_matches(
                    target_text,
                    min_entropy=self.policy.min_entropy,
                    excluded_spans=local_spans,
                ):
                    _accept(start, end, finding, record_span=record_spans)

        _scan_text(text, record_spans=True)

        if _PERCENT_HEX_RE.search(text):
            decoded_url = unquote_plus(text)
            if decoded_url != text:
                _scan_text(decoded_url, record_spans=False)

        stripped_text = text.lstrip()
        if "\\" in text and stripped_text.startswith(("{", "[", '"')):
            try:
                parsed = json.loads(stripped_text, object_pairs_hook=list)
            except (json.JSONDecodeError, RecursionError, ValueError):
                parsed = None
                inspection_truncated = True
            if parsed is not None:
                decoded_strings, strings_truncated = _iter_json_strings(parsed)
                if strings_truncated:
                    inspection_truncated = True
                for decoded_str in decoded_strings:
                    _scan_text(decoded_str, record_spans=False)
            elif "\\u" in text:
                _scan_text(_unescape_raw_unicode(text), record_spans=False)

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
            inspection_truncated=inspection_truncated,
            findings_suppressed=dedup_suppressed + cap_suppressed,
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
