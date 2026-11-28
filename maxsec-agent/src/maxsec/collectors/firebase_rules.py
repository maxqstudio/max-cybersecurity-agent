"""Static analysis of Firebase Security Rules and hosting config (no production access).

Covers Firestore/Storage rules (*.rules), Realtime Database rules (database.rules.json)
and firebase.json hosting headers.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

from maxsec.collectors.base import read_text, rel, walk_files
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.policy import PolicyEngine

ALLOW = re.compile(r"\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+(.+?))?\s*;", re.S)
TIME_LIMIT = re.compile(r"request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)")
RECURSIVE_MATCH = re.compile(r"match\s+/\{[a-zA-Z_]+=\*\*\}")
AUTH_ONLY = re.compile(r"^\s*request\.auth\s*!=\s*null\s*$")
WRITE_OPS = {"write", "create", "update", "delete"}


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def analyze_rules_text(text: str, loc: str, target: str, today: date | None = None) -> list[Finding]:
    today = today or date.today()
    clean = _strip_comments(text)
    out: list[Finding] = []
    recursive = bool(RECURSIVE_MATCH.search(clean))
    for m in ALLOW.finditer(clean):
        ops = {o.strip() for o in m.group(1).split(",") if o.strip()}
        cond = (m.group(2) or "").strip()
        line = clean.count("\n", 0, m.start()) + 1
        writes = bool(ops & WRITE_OPS)
        if not cond or cond == "true":
            out.append(Finding(
                "FB001", "Rule allows unauthenticated " + ("write" if writes else "read") + " access",
                Severity.CRITICAL if writes else Severity.HIGH, "firebase", target, location=loc, line=line,
                evidence={"rule": m.group(0).strip()[:200], "key": f"{line}:{sorted(ops)}"},
                description="Anyone on the internet can access this path, without signing in.",
                remediation="Require request.auth and check ownership, e.g. request.auth.uid == userId.",
            ))
            continue
        tm = TIME_LIMIT.search(cond)
        if tm:
            y, mo, d = (int(x) for x in tm.groups())
            try:
                expiry = date(y, mo, d)
            except ValueError:
                expiry = today
            if expiry >= today and "request.auth" not in cond:
                out.append(Finding(
                    "FB002", "Test-mode rule: open access until a date", Severity.HIGH, "firebase", target,
                    location=loc, line=line, evidence={"expires": expiry.isoformat(), "key": str(line)},
                    remediation="Replace the time-limited test-mode rule with real authorization rules.",
                ))
            elif "request.auth" not in cond:
                out.append(Finding(
                    "FB002", "Expired test-mode rule still present", Severity.LOW, "firebase", target,
                    location=loc, line=line, evidence={"expired": expiry.isoformat(), "key": str(line)},
                    remediation="Remove the leftover test-mode rule and write explicit rules.",
                ))
            continue
        if recursive and AUTH_ONLY.match(cond):
            out.append(Finding(
                "FB003", "Any signed-in user can access the whole database", Severity.MEDIUM if not writes
                else Severity.HIGH, "firebase", target, location=loc, line=line,
                evidence={"rule": m.group(0).strip()[:200], "key": f"{line}:{sorted(ops)}"},
                description="Recursive wildcard + `request.auth != null` lets any account (anyone can sign up) "
                            "read or write every document.",
                remediation="Scope rules per collection and check document ownership or custom claims.",
            ))
    return out


def analyze_rtdb(data: Any, loc: str, target: str, path: str = "") -> list[Finding]:
    out: list[Finding] = []
    if isinstance(data, dict):
        for key, value in data.items():
            if key in (".read", ".write") and (value is True or (isinstance(value, str) and value.strip() == "true")):
                writes = key == ".write"
                out.append(Finding(
                    "FB004", f"Realtime Database {key[1:]} open to everyone at '{path or '/'}'",
                    Severity.CRITICAL if writes else Severity.HIGH, "firebase", target, location=loc,
                    evidence={"path": path or "/", "key": f"{path}{key}"},
                    remediation="Use auth != null plus per-user checks, e.g. $uid === auth.uid.",
                ))
            elif isinstance(value, dict):
                out.extend(analyze_rtdb(value, loc, target, f"{path}/{key}" if key != "rules" else path))
    return out


def analyze_firebase_json(data: Any, loc: str, target: str) -> list[Finding]:
    out: list[Finding] = []
    hostings = data.get("hosting") if isinstance(data, dict) else None
    if hostings is None:
        return out
    if isinstance(hostings, dict):
        hostings = [hostings]
    for h in hostings:
        names: set[str] = set()
        for hdr in (h.get("headers") or []):
            for kv in hdr.get("headers") or []:
                if isinstance(kv, dict) and "key" in kv:
                    names.add(str(kv["key"]).lower())
        for header, sev in (("content-security-policy", Severity.LOW), ("x-content-type-options", Severity.LOW),
                            ("x-frame-options", Severity.INFO)):
            if header not in names and not (header == "x-frame-options" and "content-security-policy" in names):
                out.append(Finding(
                    "FB005", f"Hosting response header missing: {header}", sev, "firebase", target, location=loc,
                    evidence={"site": h.get("site") or h.get("target") or "default", "key": header},
                    remediation=f"Add a `{header}` header under hosting.headers in firebase.json.",
                ))
    return out


def scan_firebase(policy: PolicyEngine, root: str | Path, today: date | None = None) -> CollectorReport:
    base = policy.check_path(root)
    anchor = base if base.is_dir() else base.parent
    report = CollectorReport("firebase_rules", str(base))
    rules_f: list[Finding] = []
    rtdb_f: list[Finding] = []
    host_f: list[Finding] = []
    seen_rules = seen_rtdb = seen_cfg = 0
    errors: list[str] = []
    for path in walk_files(policy, base):
        name = path.name
        if name.endswith(".rules"):
            text = read_text(path)
            if text is not None and "service" in text:
                seen_rules += 1
                rules_f += analyze_rules_text(text, rel(path, anchor), str(base), today)
        elif name in ("database.rules.json",) or name.endswith(".rules.json"):
            seen_rtdb += 1
            try:
                rtdb_f += analyze_rtdb(json.loads(read_text(path) or "{}"), rel(path, anchor), str(base))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel(path, anchor)}: {exc}")
        elif name == "firebase.json":
            seen_cfg += 1
            try:
                host_f += analyze_firebase_json(json.loads(read_text(path) or "{}"), rel(path, anchor), str(base))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel(path, anchor)}: {exc}")
    def status(n: int) -> CheckStatus:
        return CheckStatus.PASS if n else CheckStatus.SKIPPED
    report.add(CheckResult("firebase.rules", "Firestore/Storage security rules", status(seen_rules),
                           f"{seen_rules} rules file(s)", rules_f))
    report.add(CheckResult("firebase.rtdb", "Realtime Database rules", status(seen_rtdb),
                           f"{seen_rtdb} file(s)", rtdb_f))
    report.add(CheckResult("firebase.hosting_headers", "Hosting security headers", status(seen_cfg),
                           f"{seen_cfg} firebase.json", host_f))
    if errors:
        report.add(CheckResult("firebase.parse", "Parse Firebase config", CheckStatus.UNVERIFIED,
                               "; ".join(errors)[:1000]))
    return report.finish()
