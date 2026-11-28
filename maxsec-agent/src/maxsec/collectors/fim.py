"""File integrity monitoring: SHA-256 baseline and drift detection."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from maxsec.collectors.base import rel, walk_files
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity, utcnow
from maxsec.policy import PolicyEngine

MAX_HASH_BYTES = 200_000_000


def _hash(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def build_baseline(policy: PolicyEngine, root: str | Path) -> dict[str, Any]:
    base = policy.check_path(root)
    files: dict[str, Any] = {}
    for p in walk_files(policy, base, skip_dirs={".git"}):
        digest = _hash(p)
        if digest is None:
            continue
        st = p.stat()
        files[rel(p, base)] = {"sha256": digest, "size": st.st_size, "mode": stat.filemode(st.st_mode)}
    return {"version": 1, "root": str(base), "created_at": utcnow(), "files": files}


def save_baseline(baseline: dict[str, Any], path: str | Path) -> None:
    tmp = Path(str(path) + ".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(baseline, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def check_baseline(policy: PolicyEngine, root: str | Path, baseline: dict[str, Any]) -> CollectorReport:
    current = build_baseline(policy, root)
    target = current["root"]
    report = CollectorReport("fim", target)
    old, new = baseline.get("files", {}), current["files"]
    f: list[Finding] = []
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a and not b:
            f.append(Finding("FIM001", f"File removed: {name}", Severity.MEDIUM, "fim", target, location=name,
                             evidence={"old_sha256": a["sha256"], "key": "removed"}))
        elif b and not a:
            f.append(Finding("FIM002", f"File added: {name}", Severity.LOW, "fim", target, location=name,
                             evidence={"sha256": b["sha256"], "key": "added"}))
        elif a and b and a["sha256"] != b["sha256"]:
            f.append(Finding("FIM003", f"File modified: {name}", Severity.MEDIUM, "fim", target, location=name,
                             evidence={"old_sha256": a["sha256"], "sha256": b["sha256"], "key": b["sha256"]}))
        elif a and b and a.get("mode") != b.get("mode"):
            f.append(Finding("FIM004", f"Permissions changed: {name}", Severity.MEDIUM, "fim", target, location=name,
                             evidence={"old_mode": a.get("mode"), "mode": b.get("mode"), "key": b.get("mode")}))
    report.add(CheckResult("fim.drift", "File integrity vs baseline", CheckStatus.PASS,
                           f"{len(new)} files compared to baseline from {baseline.get('created_at')}", f))
    return report.finish()
