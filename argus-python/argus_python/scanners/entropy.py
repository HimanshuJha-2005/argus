"""Shannon entropy analyzer for catching unknown high-entropy Secrets."""

from __future__ import annotations

import base64
import math
import re
from collections import Counter
from typing import Iterator

from argus_python.scanners.models import (
    FindingCategory,
    SecurityFinding,
    Severity,
    mask_value,
    spans_overlap_sorted,
)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_LOWER_HEX_128_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")


def shannon_entropy(text: str) -> float:
    """Computes Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_DIGEST_PREFIX_LABELS = ("sha256", "sha-256", "sha512", "sha-512", "digest", "checksum", "integrity")


def _is_labeled_digest_context(text: str, start: int) -> bool:
    ctx = text[max(0, start - 24) : start].lower()
    return any(lbl in ctx for lbl in _DIGEST_PREFIX_LABELS)


def _is_readable_base64_prose(token: str) -> bool:
    if not token.endswith("=") and len(token) % 4 != 0:
        return False
    try:
        decoded = base64.urlsafe_b64decode(token) if ("-" in token or "_" in token) else base64.b64decode(token, validate=True)
    except Exception:
        return False
    if len(decoded) < 4:
        return False
    try:
        text = decoded.decode("ascii")
    except UnicodeDecodeError:
        return False
    return " " in text and all((32 <= ord(c) < 127 or c in "\r\n\t") for c in text)


def _is_false_positive(token: str) -> bool:
    if _UUID_RE.match(token):
        return True
    if token.startswith(("http_", "https_", "urn_", "sha256_", "sha1_", "md5_", "pk_live_", "pk_test_")):
        return True
    if len(set(token)) < 8:
        return True
    # Pure lowercase or uppercase words joined by underscores/hyphens are usually identifiers
    if token.islower() or token.isupper():
        if "_" in token or "-" in token:
            return True
    # Ignore URL/filesystem paths like /api/v1/orders/ord_998124 unless padded base64 ending in '='
    if "/" in token and not token.endswith(("=", "==")):
        segments = [seg for seg in token.split("/") if seg]
        if len(segments) >= 2 and all(seg.islower() or seg.isdigit() or "_" in seg or "-" in seg for seg in segments):
            return True
    # Ignore pure-alphabetic CamelCase/PascalCase identifiers unless entropy is exceptionally high
    if token.isalpha() and shannon_entropy(token) < 4.7:
        return True
    return False


def iter_entropy_matches(
    text: str,
    *,
    min_entropy: float = 4.3,
    excluded_spans: list[tuple[int, int]] | None = None,
) -> Iterator[tuple[int, int, SecurityFinding]]:
    """Yields (start, end, SecurityFinding) for high-entropy tokens outside excluded spans."""
    if not text:
        return
    seen: set[str] = set()
    occupied = sorted(excluded_spans) if excluded_spans else []

    for match in _TOKEN_RE.finditer(text):
        start, end = match.start(), match.end()
        if spans_overlap_sorted(start, end, occupied):
            continue
        token = match.group(0)
        if len(token) < 20 or token in seen or _is_false_positive(token):
            continue
        if _HEX_ONLY_RE.match(token):
            # 32-char lowercase hex values are routinely OTel trace IDs, unhyphenated UUIDs, or MD5 digests
            if _LOWER_HEX_128_RE.match(token) or _is_labeled_digest_context(text, start):
                continue
            if shannon_entropy(token) >= 3.6:
                seen.add(token)
                yield (
                    start,
                    end,
                    SecurityFinding(
                        category=FindingCategory.SECRET_LEAK,
                        description="High-Entropy Hex Secret",
                        matched_sample=mask_value(token, 6, 4),
                        severity=Severity.HIGH,
                    ),
                )
            continue

        if shannon_entropy(token) >= min_entropy and not _is_readable_base64_prose(token):
            seen.add(token)
            yield (
                start,
                end,
                SecurityFinding(
                    category=FindingCategory.SECRET_LEAK,
                    description="High-Entropy Secret Token",
                    matched_sample=mask_value(token, 4, 4),
                    severity=Severity.HIGH,
                ),
            )


def scan_high_entropy(text: str, *, min_entropy: float = 4.3) -> list[SecurityFinding]:
    """Detects high-entropy tokens likely to be unmasked API keys or cryptographic secrets."""
    return [finding for _, _, finding in iter_entropy_matches(text, min_entropy=min_entropy)]
