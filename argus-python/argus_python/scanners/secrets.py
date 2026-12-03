"""Deterministic regex-based Secret rules."""

from __future__ import annotations

import re
from dataclasses import dataclass

from argus_python.scanners.models import FindingCategory, SecurityFinding, Severity, mask_value


@dataclass(frozen=True, slots=True)
class SecretRule:
    pattern: re.Pattern[str]
    description: str
    severity: Severity


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        re.compile(r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z_]{20,}"),
        "Stripe API Key",
        Severity.CRITICAL,
    ),
    SecretRule(
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "AWS Access Key ID",
        Severity.CRITICAL,
    ),
    SecretRule(
        re.compile(r"gh[pousr]_[A-Za-z0-9_]{30,}"),
        "GitHub Personal Access Token",
        Severity.CRITICAL,
    ),
    SecretRule(
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        "Google API Key",
        Severity.HIGH,
    ),
    SecretRule(
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
        "Slack API Token",
        Severity.HIGH,
    ),
    SecretRule(
        re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_.+/=-]*"),
        "JSON Web Token (JWT)",
        Severity.HIGH,
    ),
    SecretRule(
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Private Key PEM Block",
        Severity.CRITICAL,
    ),
    SecretRule(
        re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s\"']+:[^@\s\"']+@[^\s\"']+"),
        "Database Connection String with Credentials",
        Severity.CRITICAL,
    ),
)


def scan_secrets(text: str) -> list[SecurityFinding]:
    if not text:
        return []
    findings: list[SecurityFinding] = []
    for rule in SECRET_RULES:
        for match in rule.pattern.finditer(text):
            findings.append(
                SecurityFinding(
                    category=FindingCategory.SECRET_LEAK,
                    description=rule.description,
                    matched_sample=mask_value(match.group(0), 6, 4),
                    severity=rule.severity,
                )
            )
    return findings
