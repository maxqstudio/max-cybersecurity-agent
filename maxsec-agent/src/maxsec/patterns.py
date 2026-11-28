"""Secret detection patterns shared by the secret scanner and the redactor.

Patterns are deliberately conservative to keep false positives low. Test fixtures
that match these patterns are generated at runtime and never committed.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from maxsec.models import Severity


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    title: str
    severity: Severity
    regex: re.Pattern[str]
    group: int = 0
    min_entropy: float = 0.0


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "SEC001", "Private key block", Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    SecretPattern("SEC002", "AWS access key ID", Severity.HIGH, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretPattern(
        "SEC003", "GitHub token", Severity.CRITICAL,
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ),
    SecretPattern("SEC004", "Google API key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    SecretPattern("SEC005", "Slack token", Severity.HIGH, re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,72}\b")),
    SecretPattern("SEC006", "Stripe live secret key", Severity.CRITICAL, re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,99}\b")),
    SecretPattern(
        "SEC007", "Google service account private key", Severity.CRITICAL,
        re.compile(r'"type"\s*:\s*"service_account"'),
    ),
    SecretPattern(
        "SEC008", "JSON Web Token", Severity.MEDIUM,
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ),
    SecretPattern(
        "SEC009", "Hard-coded credential assignment", Severity.HIGH,
        re.compile(
            r"""(?i)\b(?:api[_-]?key|api[_-]?token|secret[_-]?key|client[_-]?secret|auth[_-]?token|"""
            r"""access[_-]?token|password|passwd|cf[_-]?api[_-]?token|cloudflare[_-]?api[_-]?token)\b"""
            r"""["']?\s*[:=]\s*["']([^"'\s]{12,200})["']"""
        ),
        group=1,
        min_entropy=3.3,
    ),
    SecretPattern(
        "SEC010", "Bearer token in text", Severity.MEDIUM,
        re.compile(r"(?i)\bauthorization\s*:\s*bearer\s+([A-Za-z0-9_\-\.=]{20,})"),
        group=1,
        min_entropy=3.0,
    ),
)

PLACEHOLDER_HINTS = ("example", "changeme", "placeholder", "your_", "your-", "xxxx", "dummy", "<", "${", "{{", "redacted")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(h in low for h in PLACEHOLDER_HINTS):
        return True
    return len(set(value)) <= 3
