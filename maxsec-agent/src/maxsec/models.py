"""Core data model: findings, check results and collector reports.

Design rule (SECURITY.md): "no data is not safe". A check that could not observe its
target returns UNVERIFIED, never PASS.
"""

from __future__ import annotations

import enum
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class CheckStatus(str, enum.Enum):
    PASS = "pass"  # observed and compliant
    FAIL = "fail"  # observed and non-compliant (has findings)
    UNVERIFIED = "unverified"  # could not observe (missing tool, permission, unsupported)
    ERROR = "error"  # bug or unexpected failure inside the check
    SKIPPED = "skipped"  # not applicable on this platform/target


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    source: str
    target: str
    description: str = ""
    remediation: str = ""
    location: str | None = None
    line: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    confidence: str = "high"
    status: str = "detected"

    def fingerprint(self) -> str:
        parts = [
            self.rule_id,
            self.source,
            self.target,
            self.location or "",
            str(self.line or ""),
            str(self.evidence.get("match_hash", "")),
            str(self.evidence.get("key", "")),
        ]
        return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint(),
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "source": self.source,
            "target": self.target,
            "description": self.description,
            "remediation": self.remediation,
            "location": self.location,
            "line": self.line,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            rule_id=data["rule_id"],
            title=data["title"],
            severity=Severity.parse(data["severity"]),
            source=data["source"],
            target=data["target"],
            description=data.get("description", ""),
            remediation=data.get("remediation", ""),
            location=data.get("location"),
            line=data.get("line"),
            evidence=dict(data.get("evidence") or {}),
            confidence=data.get("confidence", "high"),
            status=data.get("status", "detected"),
        )


@dataclass
class CheckResult:
    check_id: str
    title: str
    status: CheckStatus
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "status": self.status.value,
            "detail": self.detail,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class CollectorReport:
    collector: str
    target: str
    checks: list[CheckResult] = field(default_factory=list)
    started_at: str = field(default_factory=utcnow)
    finished_at: str | None = None

    def add(self, result: CheckResult) -> CheckResult:
        if result.findings and result.status == CheckStatus.PASS:
            result.status = CheckStatus.FAIL
        self.checks.append(result)
        return result

    def finish(self) -> CollectorReport:
        self.finished_at = utcnow()
        return self

    @property
    def findings(self) -> list[Finding]:
        return [f for c in self.checks for f in c.findings]

    def coverage(self) -> dict[str, int]:
        counts = {s.value: 0 for s in CheckStatus}
        for c in self.checks:
            counts[c.status.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "collector": self.collector,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "coverage": self.coverage(),
            "checks": [c.to_dict() for c in self.checks],
        }


def max_severity(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: s.rank)


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)
