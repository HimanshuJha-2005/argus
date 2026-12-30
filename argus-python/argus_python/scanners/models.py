"""Shared scanner domain types, inspection policy, and safe masking utilities."""

from __future__ import annotations

from bisect import bisect_right, insort
from dataclasses import dataclass
from enum import Enum

from argus_python.privacy import mask_sensitive_value


class FindingCategory(str, Enum):
    SECRET_LEAK = "SECRET_LEAK"
    PII_LEAK = "PII_LEAK"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    category: FindingCategory
    description: str
    matched_sample: str
    severity: Severity


@dataclass(frozen=True, slots=True)
class InspectionPolicy:
    """Configurable policy bounding local passive payload inspection."""

    scan_secrets: bool = True
    scan_pii: bool = True
    scan_entropy: bool = True
    infer_schema: bool = True
    min_entropy: float = 4.3
    max_inspect_bytes: int = 2 * 1024 * 1024
    max_findings: int = 100
    max_schema_depth: int = 32
    deduplicate: bool = True


@dataclass(frozen=True, slots=True)
class InspectionReport:
    has_leaks: bool
    findings: tuple[SecurityFinding, ...]
    inferred_schema: dict[str, object]
    inspection_truncated: bool = False
    findings_suppressed: int = 0


def mask_value(raw: str, prefix: int = 4, suffix: int = 4) -> str:
    """Masks sensitive strings so raw Secrets or PII never appear in alerts."""
    return mask_sensitive_value(raw, prefix=prefix, suffix=suffix)


def spans_overlap(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
    """Returns True if [start, end) overlaps any previously accepted span."""
    for occ_start, occ_end in occupied:
        if start < occ_end and occ_start < end:
            return True
    return False


def spans_overlap_sorted(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
    """O(log M) overlap check against a list of non-overlapping intervals sorted by start."""
    if not occupied:
        return False
    idx = bisect_right(occupied, (start, end))
    if idx > 0 and occupied[idx - 1][1] > start:
        return True
    if idx < len(occupied) and occupied[idx][0] < end:
        return True
    return False


def insert_span_sorted(occupied: list[tuple[int, int]], start: int, end: int) -> None:
    """Inserts [start, end) into a sorted interval list."""
    insort(occupied, (start, end))
