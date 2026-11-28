"""GitHub Actions workflow auditor (supply chain + CI injection risks).

Line-oriented on purpose: no YAML dependency, robust on partial/invalid files.
"""

from __future__ import annotations

import re
from pathlib import Path

from maxsec.collectors.base import read_text, rel, walk_files
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.policy import PolicyEngine

USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
SHA = re.compile(r"^[0-9a-f]{40}$")
RUN_START = re.compile(r"^(\s*)-?\s*run:\s*(.*)$")
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits"
    r"|pages|workflow_run)[^}]*(?:title|body|message|name|label|ref|email|head_branch)[^}]*"
    r"|github\.head_ref)\s*\}\}"
)
PIPE_SHELL = re.compile(r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
PR_HEAD_CHECKOUT = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/")


def _is_workflow(path: Path) -> bool:
    parts = path.as_posix()
    return path.suffix in (".yml", ".yaml") and ("/.github/workflows/" in parts or path.name == "action.yml")


def scan_workflows(policy: PolicyEngine, root: str | Path) -> CollectorReport:
    base = policy.check_path(root)
    report = CollectorReport("workflows", str(base))
    files = [p for p in walk_files(policy, base, skip_dirs={"node_modules", ".venv"}) if _is_workflow(p)]
    if not files:
        report.add(CheckResult("workflows.present", "GitHub Actions workflows", CheckStatus.SKIPPED,
                               "no workflow files found"))
        return report.finish()
    pin, perms, inject, prt, pipe = [], [], [], [], []
    for path in files:
        text = read_text(path) or ""
        loc = rel(path, base if base.is_dir() else base.parent)
        f = _audit_one(text, loc, str(base))
        pin += f["pin"]
        perms += f["perms"]
        inject += f["inject"]
        prt += f["prt"]
        pipe += f["pipe"]
    detail = f"{len(files)} workflow file(s)"
    report.add(CheckResult("workflows.pinning", "Actions pinned to full commit SHA", CheckStatus.PASS, detail, pin))
    report.add(CheckResult("workflows.permissions", "Least-privilege GITHUB_TOKEN", CheckStatus.PASS, detail, perms))
    report.add(CheckResult("workflows.injection", "No untrusted input in run scripts", CheckStatus.PASS, detail,
                           inject))
    report.add(CheckResult("workflows.pull_request_target", "Safe pull_request_target usage", CheckStatus.PASS,
                           detail, prt))
    report.add(CheckResult("workflows.remote_script", "No curl|sh remote execution", CheckStatus.PASS, detail,
                           pipe))
    return report.finish()


def _audit_one(text: str, loc: str, target: str) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {k: [] for k in ("pin", "perms", "inject", "prt", "pipe")}
    lines = text.splitlines()
    has_top_permissions = any(re.match(r"^permissions\s*:", ln) for ln in lines)
    is_action = loc.endswith("action.yml")
    run_indent: int | None = None
    for i, line in enumerate(lines, start=1):
        stripped = line.split("#", 1)[0] if not line.lstrip().startswith("run:") else line
        if run_indent is not None:
            indent = len(line) - len(line.lstrip())
            if line.strip() and indent <= run_indent:
                run_indent = None
        m = USES.match(stripped)
        if m:
            ref = m.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://"):
                _, _, version = ref.partition("@")
                if not SHA.match(version):
                    out["pin"].append(Finding(
                        "WF001", "Action not pinned to a commit SHA", Severity.MEDIUM, "workflows", target,
                        location=loc, line=i, evidence={"uses": ref, "key": ref},
                        description="Tags and branches are mutable; a compromised upstream can change what runs.",
                        remediation="Pin to the full 40-character commit SHA and keep the tag in a comment.",
                    ))
            elif ref.startswith("docker://") and "@sha256:" not in ref:
                out["pin"].append(Finding(
                    "WF001", "Container action not pinned to a digest", Severity.MEDIUM, "workflows", target,
                    location=loc, line=i, evidence={"uses": ref, "key": ref},
                    remediation="Reference the image by @sha256 digest.",
                ))
        if re.match(r"^\s*permissions\s*:\s*write-all", line):
            out["perms"].append(Finding(
                "WF003", "Workflow grants write-all permissions", Severity.HIGH, "workflows", target,
                location=loc, line=i,
                remediation="Declare only the scopes each job needs, e.g. `permissions: contents: read`.",
            ))
        rm = RUN_START.match(line)
        if rm:
            run_indent = len(rm.group(1))
            body = rm.group(2)
            _check_run_line(body, loc, i, target, out)
        elif run_indent is not None:
            _check_run_line(line, loc, i, target, out)
        if re.match(r"^\s*(?:-\s*)?pull_request_target\b|^on:\s*\[?.*pull_request_target", line):
            if PR_HEAD_CHECKOUT.search(text):
                out["prt"].append(Finding(
                    "WF002", "pull_request_target checks out untrusted PR code", Severity.CRITICAL, "workflows",
                    target, location=loc, line=i,
                    description="Runs fork code with a privileged token and secrets ('pwn request').",
                    remediation="Use pull_request for untrusted code, or never check out the PR head in this job.",
                ))
            else:
                out["prt"].append(Finding(
                    "WF002", "pull_request_target trigger in use", Severity.LOW, "workflows", target,
                    location=loc, line=i, confidence="medium",
                    remediation="Review that no untrusted code or input is executed with the privileged token.",
                ))
    if not has_top_permissions and not is_action:
        out["perms"].append(Finding(
            "WF004", "No top-level permissions block", Severity.MEDIUM, "workflows", target, location=loc, line=1,
            description="Without it the token inherits repository defaults, which may be read/write.",
            remediation="Add `permissions: contents: read` at the top level and widen per job only as needed.",
        ))
    return out


def _check_run_line(text: str, loc: str, line: int, target: str, out: dict[str, list[Finding]]) -> None:
    for m in UNTRUSTED_EXPR.finditer(text):
        out["inject"].append(Finding(
            "WF005", "Untrusted event data interpolated into a run script", Severity.HIGH, "workflows", target,
            location=loc, line=line, evidence={"expression": m.group(0), "key": m.group(0)},
            description="Attacker-controlled text (titles, branch names, bodies) becomes shell code.",
            remediation="Pass the value through an env: variable and reference it as \"$VAR\" in the script.",
        ))
    if PIPE_SHELL.search(text):
        out["pipe"].append(Finding(
            "WF006", "Remote script piped to a shell", Severity.MEDIUM, "workflows", target, location=loc,
            line=line, remediation="Download, verify a checksum/signature, then execute.",
        ))
