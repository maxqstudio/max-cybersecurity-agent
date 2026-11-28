"""Built-in secret scanner (no external dependency). Evidence is always redacted."""

from __future__ import annotations

from pathlib import Path

from maxsec.collectors.base import read_text, rel, walk_files
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.patterns import SECRET_PATTERNS, looks_like_placeholder, shannon_entropy
from maxsec.policy import PolicyEngine
from maxsec.redact import fingerprint_secret, preview

SUPPRESS = "maxsec:ignore"
ENV_FILE_NAMES = {".env", ".env.local", ".env.production", ".dev.vars"}


def scan_secrets(policy: PolicyEngine, root: str | Path) -> CollectorReport:
    base = policy.check_path(root)
    report = CollectorReport("secrets", str(base))
    findings: list[Finding] = []
    scanned = skipped = 0
    for path in walk_files(policy, base):
        r = rel(path, base if base.is_dir() else base.parent)
        if path.name in ENV_FILE_NAMES:
            findings.append(Finding(
                "SEC100", "Environment secrets file present in project tree", Severity.MEDIUM, "secrets",
                str(base), location=r,
                description="Local env files frequently contain credentials and are easy to commit by mistake.",
                remediation="Ensure the file is git-ignored and move secrets to an OS keychain or secret manager.",
            ))
        text = read_text(path)
        if text is None:
            skipped += 1
            continue
        scanned += 1
        findings.extend(_scan_text(text, r, str(base)))
    detail = f"scanned {scanned} files, skipped {skipped} binary/large"
    report.add(CheckResult("secrets.patterns", "Hard-coded secrets", CheckStatus.PASS, detail, findings))
    return report.finish()


def _scan_text(text: str, location: str, target: str) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if SUPPRESS in line or len(line) > 5000:
            continue
        for pat in SECRET_PATTERNS:
            for m in pat.regex.finditer(line):
                value = m.group(pat.group) if pat.group else m.group(0)
                if pat.group and (looks_like_placeholder(value) or shannon_entropy(value) < pat.min_entropy):
                    continue
                out.append(Finding(
                    pat.rule_id, pat.title, pat.severity, "secrets", target, location=location, line=lineno,
                    description=f"{pat.title} detected. The value is redacted in all agent output.",
                    remediation="Revoke/rotate the credential at the provider first, then remove it from the "
                                "file and git history; load secrets from a vault or environment at runtime.",
                    evidence={"preview": preview(value), "match_hash": fingerprint_secret(value)},
                ))
    return out
