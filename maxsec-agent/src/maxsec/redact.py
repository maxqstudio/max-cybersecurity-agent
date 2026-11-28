"""Redaction of secrets from any text or structure before it is stored, logged,
alerted or sent to an AI provider."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from maxsec.patterns import SECRET_PATTERNS

SENSITIVE_KEY = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|authorization|cookie|private[_-]?key|credential)")
_EXTRA = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.=]{8,}"),
    re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{8,}"),
    re.compile(r"(?i)((?:token|key|secret|password|sig|signature)=)[^&\s\"']{6,}"),
)
_PRIVATE_KEY_BODY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)", re.S
)


def fingerprint_secret(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def preview(value: str) -> str:
    """Safe preview: never more than 4 leading characters of a secret."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * min(12, len(value) - 4)


def redact_text(text: str) -> str:
    if not text:
        return text
    out = _PRIVATE_KEY_BODY.sub("[REDACTED:private-key]", text)
    for pat in SECRET_PATTERNS:
        if pat.group:
            out = pat.regex.sub(lambda m, p=pat: _sub_group(m, p.group, p.rule_id), out)
        else:
            out = pat.regex.sub(f"[REDACTED:{pat.rule_id}]", out)
    for rx in _EXTRA:
        out = rx.sub(lambda m: m.group(1) + "[REDACTED]", out)
    return out


def _sub_group(match: re.Match[str], group: int, rule_id: str) -> str:
    whole = match.group(0)
    start, end = match.span(group)
    base = match.start(0)
    return whole[: start - base] + f"[REDACTED:{rule_id}]" + whole[end - base :]


def redact_obj(obj: Any, _depth: int = 0) -> Any:
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            if isinstance(k, str) and SENSITIVE_KEY.search(k) and isinstance(v, (str, int, float)) and v != "":
                result[k] = "[REDACTED]"
            else:
                result[k] = redact_obj(v, _depth + 1)
        return result
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, _depth + 1) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj
