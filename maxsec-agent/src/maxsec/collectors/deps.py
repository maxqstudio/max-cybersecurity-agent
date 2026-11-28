"""Dependency hygiene: unpinned versions, missing lockfiles, optional OSV vulnerability scan."""

from __future__ import annotations

import json
import re
from pathlib import Path

from maxsec.collectors.base import read_text, rel, walk_files
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.policy import PolicyEngine

LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")
LOOSE_NPM = re.compile(r"^(?:\*|latest|x|)$|^(?:git|https?)://|^github:")
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(.*)$")


def scan_deps(policy: PolicyEngine, root: str | Path, runner=None) -> CollectorReport:
    base = policy.check_path(root)
    anchor = base if base.is_dir() else base.parent
    report = CollectorReport("deps", str(base))
    pin: list[Finding] = []
    manifests = 0
    for path in walk_files(policy, base):
        loc = rel(path, anchor)
        if path.name == "package.json":
            manifests += 1
            pin += _npm(path, loc, str(base))
        elif re.match(r"^requirements.*\.txt$", path.name):
            manifests += 1
            pin += _requirements(path, loc, str(base))
    report.add(CheckResult("deps.pinning", "Dependency versions pinned/locked",
                           CheckStatus.PASS if manifests else CheckStatus.SKIPPED, f"{manifests} manifest(s)", pin))
    report.add(_osv(runner, base, str(base)) if manifests else CheckResult(
        "deps.vulnerabilities", "Known vulnerabilities (OSV)", CheckStatus.SKIPPED, "no manifests"))
    return report.finish()


def _npm(path: Path, loc: str, target: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(read_text(path) or "{}")
    except json.JSONDecodeError:
        return out
    if not isinstance(data, dict):
        return out
    has_deps = False
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            has_deps = True
            if isinstance(ver, str) and LOOSE_NPM.match(ver.strip()):
                out.append(Finding(
                    "DEP001", f"npm dependency '{name}' uses an unbounded version ({ver or 'empty'})",
                    Severity.MEDIUM, "deps", target, location=loc, evidence={"package": name, "key": name},
                    remediation="Use a semver range and commit a lockfile; review direct git/URL dependencies.",
                ))
    if has_deps and not any((path.parent / lf).exists() for lf in LOCKFILES):
        out.append(Finding(
            "DEP002", "package.json without a lockfile", Severity.LOW, "deps", target, location=loc,
            remediation="Commit package-lock.json (or yarn/pnpm lock) and install with `npm ci`.",
        ))
    for script in ("preinstall", "install", "postinstall"):
        cmd = (data.get("scripts") or {}).get(script)
        if isinstance(cmd, str) and re.search(r"curl|wget|Invoke-WebRequest|iwr\b", cmd):
            out.append(Finding(
                "DEP003", f"Install script '{script}' downloads remote content", Severity.HIGH, "deps", target,
                location=loc, evidence={"script": script, "key": script},
                remediation="Avoid network fetches in lifecycle scripts.",
            ))
    return out


def _requirements(path: Path, loc: str, target: str) -> list[Finding]:
    out: list[Finding] = []
    for i, raw in enumerate((read_text(path) or "").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = REQ_LINE.match(line)
        if m and "==" not in m.group(2) and "@" not in m.group(2):
            out.append(Finding(
                "DEP004", f"Python requirement '{m.group(1)}' not pinned", Severity.LOW, "deps", target,
                location=loc, line=i, evidence={"package": m.group(1), "key": m.group(1)},
                remediation="Pin exact versions (==) and ideally use --require-hashes.",
            ))
    return out


def _osv(runner, base: Path, target: str) -> CheckResult:
    title = "Known vulnerabilities (OSV)"
    if runner is None:
        return CheckResult("deps.vulnerabilities", title, CheckStatus.UNVERIFIED, "no runner provided")
    res = runner.run("osv.scan", path=str(base))
    if not res.available:
        return CheckResult("deps.vulnerabilities", title, CheckStatus.UNVERIFIED,
                           "osv-scanner not installed: vulnerability lookup NOT performed")
    if res.timed_out or res.error:
        return CheckResult("deps.vulnerabilities", title, CheckStatus.UNVERIFIED, res.error or "timeout")
    return parse_osv(res.stdout, target)


def parse_osv(text: str, target: str) -> CheckResult:
    title = "Known vulnerabilities (OSV)"
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError:
        return CheckResult("deps.vulnerabilities", title, CheckStatus.UNVERIFIED, "unparseable osv-scanner output")
    out: list[Finding] = []
    for res in data.get("results", []) or []:
        loc = (res.get("source") or {}).get("path")
        for pkg in res.get("packages", []) or []:
            info = pkg.get("package") or {}
            vulns = [v.get("id") for v in pkg.get("vulnerabilities", []) or [] if v.get("id")]
            if vulns:
                out.append(Finding(
                    "DEP010", f"{info.get('name')} {info.get('version')} has {len(vulns)} known vulnerability(ies)",
                    Severity.HIGH if len(vulns) > 2 else Severity.MEDIUM, "deps", target, location=loc,
                    evidence={"package": info.get("name"), "version": info.get("version"), "ids": vulns[:20],
                              "key": f"{info.get('name')}@{info.get('version')}"},
                    remediation="Upgrade to a fixed version; see https://osv.dev for each advisory.",
                ))
    return CheckResult("deps.vulnerabilities", title, CheckStatus.PASS, "osv-scanner completed", out)
