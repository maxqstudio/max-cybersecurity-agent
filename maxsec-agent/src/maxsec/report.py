"""Report renderers: JSON, SARIF 2.1.0 (GitHub code scanning compatible), Markdown, HTML."""

from __future__ import annotations

import html
import json
from typing import Any

from maxsec import __version__
from maxsec.models import CollectorReport, Finding, Severity, utcnow
from maxsec.redact import redact_obj

SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def _all_findings(reports: list[CollectorReport]) -> list[Finding]:
    fs = [f for r in reports for f in r.findings]
    fs.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.location or "", f.line or 0))
    return fs


def summary(reports: list[CollectorReport]) -> dict[str, Any]:
    fs = _all_findings(reports)
    by_sev = {s.value: 0 for s in Severity}
    for f in fs:
        by_sev[f.severity.value] += 1
    coverage: dict[str, int] = {}
    for r in reports:
        for k, v in r.coverage().items():
            coverage[k] = coverage.get(k, 0) + v
    return {"findings": len(fs), "by_severity": by_sev, "coverage": coverage}


def to_json(reports: list[CollectorReport]) -> str:
    doc = {
        "tool": "maxsec-agent", "version": __version__, "generated_at": utcnow(),
        "summary": summary(reports), "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(redact_obj(doc), indent=2, sort_keys=True, ensure_ascii=False)


def to_sarif(reports: list[CollectorReport]) -> str:
    fs = _all_findings(reports)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in fs:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.rule_id, "shortDescription": {"text": f.title},
            "help": {"text": f.remediation or f.title},
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "tags": ["security", f.source]},
        })
        res: dict[str, Any] = {
            "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.remediation}".strip()},
            "partialFingerprints": {"maxsecFingerprint/v1": f.fingerprint()},
            "properties": {"severity": f.severity.value, "source": f.source, "target": f.target,
                           "evidence": f.evidence},
        }
        if f.location:
            loc: dict[str, Any] = {"artifactLocation": {"uri": f.location}}
            if f.line:
                loc["region"] = {"startLine": int(f.line)}
            res["locations"] = [{"physicalLocation": loc}]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "maxsec-agent", "version": __version__,
                                "informationUri": "https://github.com/maxqstudio/max-cybersecurity-agent",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(redact_obj(doc), indent=2, sort_keys=True)


def to_markdown(reports: list[CollectorReport]) -> str:
    s = summary(reports)
    lines = ["# MAX Security Agent report", "", f"Generated: {utcnow()}", "",
             "| Severity | Count |", "|---|---|"]
    for sev in reversed(list(Severity)):
        lines.append(f"| {sev.value} | {s['by_severity'][sev.value]} |")
    lines += ["", "## Coverage", "", "| Collector | Target | pass | fail | unverified | error | skipped |",
              "|---|---|---|---|---|---|---|"]
    for r in reports:
        c = r.coverage()
        lines.append(f"| {r.collector} | `{r.target}` | {c['pass']} | {c['fail']} | {c['unverified']} | "
                     f"{c['error']} | {c['skipped']} |")
    unverified = [(r.collector, c) for r in reports for c in r.checks if c.status.value in ("unverified", "error")]
    if unverified:
        lines += ["", "> **No data is not safe.** These checks could not observe their target:", ""]
        for col, c in unverified:
            lines.append(f"- `{col}/{c.check_id}` ({c.status.value}): {_md(c.detail)}")
    lines += ["", "## Findings", ""]
    fs = _all_findings(reports)
    if not fs:
        lines.append("No findings in the checks that ran.")
    for f in fs:
        where = f" `{f.location}{':' + str(f.line) if f.line else ''}`" if f.location else ""
        lines.append(f"- **{f.severity.value.upper()}** `{f.rule_id}` {_md(f.title)}{where}")
        if f.remediation:
            lines.append(f"  - Fix: {_md(f.remediation)}")
    return "\n".join(redact_obj(lines)) + "\n"


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_html(reports: list[CollectorReport]) -> str:
    s = summary(reports)
    e = html.escape
    rows = []
    for f in _all_findings(reports):
        rows.append(
            f"<tr class='{e(f.severity.value)}'><td>{e(f.severity.value)}</td><td>{e(f.rule_id)}</td>"
            f"<td>{e(redact_obj(f.title))}</td><td>{e(f.location or f.target)}{':' + str(f.line) if f.line else ''}"
            f"</td><td>{e(redact_obj(f.remediation))}</td></tr>"
        )
    cov = "".join(
        f"<tr><td>{e(r.collector)}</td><td>{e(r.target)}</td>"
        + "".join(f"<td>{v}</td>" for v in r.coverage().values()) + "</tr>"
        for r in reports
    )
    sev = " · ".join(f"{e(k)}: {v}" for k, v in s["by_severity"].items())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MAX Security Agent report</title>
<style>
:root{{--bg:#fff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--crit:#a40e26;--high:#bc4c00;--med:#9a6700}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--line:#30363d;
--crit:#ff7b72;--high:#ffa657;--med:#d29922}}}}
body{{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:16px}}
table{{border-collapse:collapse;width:100%;margin:12px 0}}td,th{{border-bottom:1px solid var(--line);padding:6px;
text-align:left;vertical-align:top}}.critical td:first-child{{color:var(--crit);font-weight:700}}
.high td:first-child{{color:var(--high);font-weight:700}}.medium td:first-child{{color:var(--med)}}
.muted{{color:var(--muted)}}
</style></head><body>
<h1>MAX Security Agent report</h1><p class="muted">Generated {e(utcnow())} · {s['findings']} findings · {sev}</p>
<h2>Coverage</h2><table><tr><th>Collector</th><th>Target</th><th>pass</th><th>fail</th><th>unverified</th>
<th>error</th><th>skipped</th></tr>{cov}</table>
<p class="muted">Unverified means the agent could not observe the target. Missing data is not evidence of safety.</p>
<h2>Findings</h2><table><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Location</th><th>Remediation</th></tr>
{''.join(rows) or '<tr><td colspan=5>No findings in the checks that ran.</td></tr>'}</table>
</body></html>
"""


RENDERERS = {"json": to_json, "sarif": to_sarif, "md": to_markdown, "markdown": to_markdown, "html": to_html}
