"""Deterministic PII detectors with Luhn credit card verification."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from argus_python.scanners.models import FindingCategory, SecurityFinding, Severity, mask_value


def luhn_valid(digits: str) -> bool:
    """Validates a numeric sequence using the Luhn checksum algorithm."""
    clean = re.sub(r"\D", "", digits)
    if not (13 <= len(clean) <= 19):
        return False
    total = 0
    reverse_digits = clean[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


@dataclass(frozen=True, slots=True)
class PiiRule:
    pattern: re.Pattern[str]
    description: str
    severity: Severity
    validator: Callable[[str], bool] | None = None


PII_RULES: tuple[PiiRule, ...] = (
    PiiRule(
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "Payment Card Number (Luhn-Verified)",
        Severity.HIGH,
        validator=luhn_valid,
    ),
    PiiRule(
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Email Address",
        Severity.MEDIUM,
    ),
    PiiRule(
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "Indian PAN Identifier",
        Severity.HIGH,
    ),
    PiiRule(
        re.compile(r"\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b"),
        "Indian Aadhaar Number",
        Severity.HIGH,
    ),
    PiiRule(
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "US Social Security Number (SSN)",
        Severity.HIGH,
    ),
    PiiRule(
        re.compile(r"(?:\+?\d{1,3}[ -]?)?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4}\b"),
        "Phone Number",
        Severity.LOW,
    ),
)


def scan_pii(text: str) -> list[SecurityFinding]:
    if not text:
        return []
    findings: list[SecurityFinding] = []
    for rule in PII_RULES:
        for match in rule.pattern.finditer(text):
            raw = match.group(0).strip()
            if rule.validator and not rule.validator(raw):
                continue
            findings.append(
                SecurityFinding(
                    category=FindingCategory.PII_LEAK,
                    description=rule.description,
                    matched_sample=mask_value(raw, 2, 4),
                    severity=rule.severity,
                )
            )
    return findings
