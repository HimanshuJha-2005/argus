"""Shared scanner domain types and safe masking utilities."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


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
class InspectionReport:
    has_leaks: bool
    findings: tuple[SecurityFinding, ...]
    inferred_schema: dict[str, object]


def mask_value(raw: str, prefix: int = 4, suffix: int = 4) -> str:
    """Masks sensitive strings so raw Secrets or PII never appear in alerts."""
    if len(raw) <= prefix + suffix:
        return "***"
    return f"{raw[:prefix]}...{raw[-suffix:]}"
