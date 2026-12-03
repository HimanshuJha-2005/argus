"""Shannon entropy analyzer for catching unknown high-entropy Secrets."""

from __future__ import annotations

import math
import re
from collections import Counter

from argus_python.scanners.models import FindingCategory, SecurityFinding, Severity, mask_value

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def shannon_entropy(text: str) -> float:
    """Computes Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_false_positive(token: str) -> bool:
    if _UUID_RE.match(token):
        return True
    if token.startswith(("http_", "https_", "urn_", "sha256_")):
        return True
    # Pure lowercase or uppercase words joined by underscores/hyphens are usually identifiers, not secrets
    if token.islower() or token.isupper():
        return "_" in token or "-" in token
    return False


def scan_high_entropy(text: str, *, min_entropy: float = 4.3) -> list[SecurityFinding]:
    """Detects high-entropy tokens likely to be unmasked API keys or cryptographic secrets."""
    if not text:
        return []
    findings: list[SecurityFinding] = []
    seen: set[str] = set()

    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if token in seen or _is_false_positive(token):
            continue
        if _HEX_ONLY_RE.match(token):
            if shannon_entropy(token) >= 3.2:
                seen.add(token)
                findings.append(
                    SecurityFinding(
                        category=FindingCategory.SECRET_LEAK,
                        description="High-Entropy Hex Secret",
                        matched_sample=mask_value(token, 6, 4),
                        severity=Severity.HIGH,
                    )
                )
            continue

        if shannon_entropy(token) >= min_entropy:
            seen.add(token)
            findings.append(
                SecurityFinding(
                    category=FindingCategory.SECRET_LEAK,
                    description="High-Entropy Secret Token",
                    matched_sample=mask_value(token, 4, 4),
                    severity=Severity.HIGH,
                )
            )
    return findings
