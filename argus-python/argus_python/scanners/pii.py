"""Deterministic PII detectors with Luhn credit card verification and low false positives."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator, Literal

from argus_python.scanners.models import (
    FindingCategory,
    SecurityFinding,
    Severity,
    insert_span_sorted,
    mask_value,
    spans_overlap_sorted,
)

_CARD_IIN_PREFIXES = ("2", "3", "4", "5", "6", "8")
_DIGIT_OR_HYPHEN = frozenset("0123456789-")
_PHONE_BLOCK_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-")
_EMAIL_BLOCK_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._%+-")

BoundaryMode = Literal["digit_hyphen", "alnum", "email", "phone", "phone_plus"]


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


_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_valid(raw: str) -> bool:
    clean = re.sub(r"\D", "", raw)
    if len(clean) != 12 or clean[0] not in "23456789":
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(clean)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def _iban_valid(raw: str) -> bool:
    clean = raw.strip().upper()
    if not (15 <= len(clean) <= 34):
        return False
    rearranged = clean[4:] + clean[:4]
    num_str = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged)
    return int(num_str) % 97 == 1


def _is_likely_payment_card(raw: str) -> bool:
    clean = re.sub(r"\D", "", raw)
    if not luhn_valid(clean):
        return False
    # Reject bare 13-19 digit epoch-like numbers starting with 1 unless formatted with separators
    if clean[0] not in _CARD_IIN_PREFIXES and ("-" not in raw and " " not in raw):
        return False
    return True


def _is_valid_bare_or_sep_phone(raw: str) -> bool:
    if len(raw) == 10 and raw.isdigit():
        return raw[0] in "23456789" and raw[3] in "23456789"
    return True


def _passes_boundary(text: str, start: int, end: int, mode: BoundaryMode) -> bool:
    prev_ch = text[start - 1] if start > 0 else ""
    next_ch = text[end] if end < len(text) else ""
    if mode == "digit_hyphen":
        return prev_ch not in _DIGIT_OR_HYPHEN and next_ch not in _DIGIT_OR_HYPHEN
    if mode == "alnum":
        return (not prev_ch or not prev_ch.isalnum()) and (not next_ch or not next_ch.isalnum())
    if mode == "email":
        return prev_ch not in _EMAIL_BLOCK_CHARS and next_ch not in _EMAIL_BLOCK_CHARS
    if mode in ("phone", "phone_plus"):
        if prev_ch == "." and start >= 2 and text[start - 2].isdigit():
            return False
        if next_ch == "." and end + 1 < len(text) and text[end + 1].isdigit():
            return False
    if mode == "phone_plus":
        return (prev_ch not in _PHONE_BLOCK_CHARS and prev_ch != "+") and (
            not next_ch or (not next_ch.isalnum() and next_ch != "_")
        )
    return prev_ch not in _PHONE_BLOCK_CHARS and next_ch not in _PHONE_BLOCK_CHARS


@dataclass(frozen=True, slots=True)
class PiiRule:
    pattern: re.Pattern[str]
    description: str
    severity: Severity
    boundary: BoundaryMode
    validator: Callable[[str], bool] | None = None
    required_char: str | None = None


PII_RULES: tuple[PiiRule, ...] = (
    PiiRule(
        re.compile(r"\d{4}(?:[ -]?\d){9,15}"),
        "Payment Card Number (Luhn-Verified)",
        Severity.HIGH,
        boundary="digit_hyphen",
        validator=_is_likely_payment_card,
    ),
    PiiRule(
        re.compile(r"(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}"),
        "US Social Security Number (SSN)",
        Severity.HIGH,
        boundary="digit_hyphen",
        required_char="-",
    ),
    PiiRule(
        re.compile(r"[A-Z]{5}[0-9]{4}[A-Z]"),
        "Indian PAN Identifier",
        Severity.HIGH,
        boundary="alnum",
    ),
    PiiRule(
        re.compile(r"[2-9]\d{3}(?:[ -]\d{4}[ -]\d{4}|\d{8})"),
        "Indian Aadhaar Number",
        Severity.HIGH,
        boundary="digit_hyphen",
        validator=_verhoeff_valid,
    ),
    PiiRule(
        re.compile(r"[A-Z]{2}\d{2}[A-Za-z0-9]{11,30}"),
        "International Bank Account Number (IBAN)",
        Severity.HIGH,
        boundary="alnum",
        validator=_iban_valid,
    ),
    PiiRule(
        re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}\.[A-Za-z]{2,24}"
        ),
        "Email Address",
        Severity.MEDIUM,
        boundary="email",
        required_char="@",
    ),
    PiiRule(
        re.compile(r"\+\d{1,3}[ .-]?(?:\(\d{2,4}\)|\d{2,4})[ .-]?\d{3,4}[ .-]?\d{4}"),
        "Phone Number",
        Severity.LOW,
        boundary="phone_plus",
        required_char="+",
    ),
    PiiRule(
        re.compile(r"\(\d{3}\)[ .-]?\d{3}[ .-]?\d{4}"),
        "Phone Number",
        Severity.LOW,
        boundary="phone",
        required_char="(",
    ),
    PiiRule(
        re.compile(r"(?:1[ .-]\d{3}[ .-]\d{3}[ .-]\d{4}|\d{3}(?:[ .-]\d{3}[ .-]\d{4}|\d{2}[ -]\d{5}|\d{7}))"),
        "Phone Number",
        Severity.LOW,
        boundary="phone",
        validator=_is_valid_bare_or_sep_phone,
    ),
)


def iter_pii_matches(
    text: str,
    *,
    excluded_spans: list[tuple[int, int]] | None = None,
) -> Iterator[tuple[int, int, SecurityFinding]]:
    """Yields non-overlapping (start, end, SecurityFinding) matches in rule priority order."""
    if not text:
        return
    occupied: list[tuple[int, int]] = sorted(excluded_spans) if excluded_spans else []
    for rule in PII_RULES:
        if rule.required_char and rule.required_char not in text:
            continue
        for match in rule.pattern.finditer(text):
            start, end = match.start(), match.end()
            if not _passes_boundary(text, start, end, rule.boundary):
                continue
            if spans_overlap_sorted(start, end, occupied):
                continue
            raw = match.group(0).strip()
            if rule.validator and not rule.validator(raw):
                continue
            insert_span_sorted(occupied, start, end)
            yield (
                start,
                end,
                SecurityFinding(
                    category=FindingCategory.PII_LEAK,
                    description=rule.description,
                    matched_sample=mask_value(raw, 2, 4),
                    severity=rule.severity,
                ),
            )


def scan_pii(text: str) -> list[SecurityFinding]:
    return [finding for _, _, finding in iter_pii_matches(text)]
