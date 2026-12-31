"""Deterministic regex-based Secret rules."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator

from argus_python.scanners.models import FindingCategory, SecurityFinding, Severity, mask_value


@dataclass(frozen=True, slots=True)
class SecretRule:
    pattern: re.Pattern[str]
    description: str
    severity: Severity
    required_substrings: tuple[str, ...] = ()


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_]{20,}(?![A-Za-z0-9_])"),
        "Stripe API Key",
        Severity.CRITICAL,
        required_substrings=("_live_", "_test_"),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
        "Anthropic API Key",
        Severity.CRITICAL,
        required_substrings=("sk-ant-",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
        "OpenAI API Key",
        Severity.CRITICAL,
        required_substrings=("sk-proj-", "sk-svcacct-"),
    ),
    SecretRule(
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        "AWS Access Key ID",
        Severity.CRITICAL,
        required_substrings=("AKIA", "ASIA"),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"),
        "GitHub Personal Access Token",
        Severity.CRITICAL,
        required_substrings=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
        "npm Access Token",
        Severity.CRITICAL,
        required_substrings=("npm_",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])pypi-AgEI[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
        "PyPI API Token",
        Severity.CRITICAL,
        required_substrings=("pypi-AgEI",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_.-])"),
        "SendGrid API Key",
        Severity.CRITICAL,
        required_substrings=("SG.",),
    ),
    SecretRule(
        re.compile(r"AccountKey=[A-Za-z0-9+/=]{32,}"),
        "Azure Storage Account Key",
        Severity.CRITICAL,
        required_substrings=("AccountKey=",),
    ),
    SecretRule(
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
        "Private Key PEM Block",
        Severity.CRITICAL,
        required_substrings=("-----BEGIN ",),
    ),
    SecretRule(
        re.compile(
            r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s\"'<>]{1,128}+:(?:[^@\s\"'<>:]|:(?!//)){1,256}+@[^\s\"'<>]{1,512}"
        ),
        "Database Connection String with Credentials",
        Severity.CRITICAL,
        required_substrings=("://",),
    ),
    SecretRule(
        re.compile(r"jdbc:[a-z0-9+:]+://[^\s\"'<>]{1,256}(?:password|pwd)=[^\s&;\"'<>]{4,}"),
        "JDBC Connection String with Password",
        Severity.CRITICAL,
        required_substrings=("jdbc:",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
        "HuggingFace Access Token",
        Severity.HIGH,
        required_substrings=("hf_",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])"),
        "Twilio API Key",
        Severity.HIGH,
        required_substrings=("SK",),
    ),
    SecretRule(
        re.compile(r"\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])"),
        "HTTP Basic Authentication Credentials",
        Severity.HIGH,
        required_substrings=("Basic ",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        "Google API Key",
        Severity.HIGH,
        required_substrings=("AIza",),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\d+-[A-Za-z0-9-]+-\d+-[A-Za-z0-9]+)(?![A-Za-z0-9_-])"),
        "Slack API Token",
        Severity.HIGH,
        required_substrings=("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"),
    ),
    SecretRule(
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_.+/=-]*"),
        "JSON Web Token (JWT)",
        Severity.HIGH,
        required_substrings=("eyJ",),
    ),
)


def iter_secret_matches(text: str) -> Iterator[tuple[int, int, SecurityFinding]]:
    """Yields (start, end, SecurityFinding) for deterministic Secret rule matches."""
    if not text:
        return
    for rule in SECRET_RULES:
        if rule.required_substrings and not any(sub in text for sub in rule.required_substrings):
            continue
        for match in rule.pattern.finditer(text):
            yield (
                match.start(),
                match.end(),
                SecurityFinding(
                    category=FindingCategory.SECRET_LEAK,
                    description=rule.description,
                    matched_sample=mask_value(match.group(0), 6, 4),
                    severity=rule.severity,
                ),
            )


def scan_secrets(text: str) -> list[SecurityFinding]:
    return [finding for _, _, finding in iter_secret_matches(text)]
