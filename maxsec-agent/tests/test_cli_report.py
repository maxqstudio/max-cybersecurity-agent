import json

from harness.synthetic import cloudflare_fixture, fake_secrets

from maxsec.cli import main
from maxsec.collectors import secrets
from maxsec.report import to_html, to_markdown, to_sarif


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_scan_all_exit_codes(tmp_path, capsys, vuln_project, clean_project):
    root, _ = vuln_project
    st = str(tmp_path / "st")
    code, out, _ = run(capsys, "--state-dir", st, "--quiet", "scan", "all", str(root), "--format", "json")
    assert code == 1
    doc = json.loads(out)
    assert doc["summary"]["by_severity"]["critical"] > 0
    code, _, _ = run(capsys, "--state-dir", st, "--quiet", "scan", "all", str(clean_project))
    assert code == 0
    code, _, _ = run(capsys, "--state-dir", st, "--quiet", "scan", "all", str(root), "--fail-on", "critical",
                     "--no-store")
    assert code == 1


def test_scope_violation_exit_2(tmp_path, capsys, clean_project):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"scope": {"paths": [str(clean_project)]}}))
    code, _, err = run(capsys, "--config", str(cfg), "--state-dir", str(tmp_path / "st"), "--quiet", "scan",
                       "secrets", str(tmp_path))
    # ad-hoc path is ignored when a config defines scope
    assert code == 2 and "policy violation" in err


def test_unknown_config_key_rejected(tmp_path, capsys):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"scop": {}}))
    code, _, err = run(capsys, "--config", str(cfg), "--state-dir", str(tmp_path / "st"), "status")
    assert code == 2 and "unknown config keys" in err


def test_no_secret_in_any_output(tmp_path, capsys, vuln_project):
    root, _ = vuln_project
    st = tmp_path / "st"
    outs = []
    for fmt in ("json", "sarif", "md", "html", "text"):
        _, out, err = run(capsys, "--state-dir", str(st), "scan", "secrets", str(root), "--format", fmt)
        outs.append(out + err)
    run(capsys, "--state-dir", str(st), "findings", "--json")
    outs.append(capsys.readouterr().out)
    blob = "\n".join(outs)
    db_bytes = b"".join(p.read_bytes() for p in st.glob("maxsec.db*"))
    alerts = (st / "alerts.jsonl").read_text() if (st / "alerts.jsonl").exists() else ""
    for k, v in fake_secrets().items():
        if k == "pem_head":
            continue
        assert v not in blob, k
        assert v.encode() not in db_bytes, k
        assert v not in alerts, k


def test_sarif_structure(vuln_project, policy_for):
    root, _ = vuln_project
    doc = json.loads(to_sarif([secrets.scan_secrets(policy_for(root), root)]))
    assert doc["version"] == "2.1.0"
    run0 = doc["runs"][0]
    ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    for r in run0["results"]:
        assert r["ruleId"] in ids and r["level"] in ("error", "warning", "note")
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_html_escapes(policy_for, tmp_path):
    from maxsec.models import CollectorReport, Finding, Severity
    r = CollectorReport("x", "<script>alert(1)</script>")
    from maxsec.models import CheckResult, CheckStatus
    r.add(CheckResult("c", "c", CheckStatus.FAIL, "", [Finding("R", "<img src=x onerror=1>", Severity.HIGH, "x",
                                                                "t")]))
    page = to_html([r.finish()])
    assert "<script>alert" not in page and "<img src=x" not in page
    assert "|" not in to_markdown([r]).split("## Findings")[1].replace("\\|", "")


def test_cloudflare_cli_fixture(tmp_path, capsys):
    fx = tmp_path / "cf.json"
    fx.write_text(json.dumps(cloudflare_fixture()))
    code, out, _ = run(capsys, "--state-dir", str(tmp_path / "st"), "--quiet", "cloudflare", "--zone", "zone-bad",
                       "--account", "acct-1", "--fixture", str(fx), "--format", "json")
    assert code == 1 and "CF001" in out


def test_strict_unverified_exit_3(tmp_path, capsys):
    fx = tmp_path / "cf.json"
    fx.write_text(json.dumps(cloudflare_fixture()))
    code, _, _ = run(capsys, "--state-dir", str(tmp_path / "st"), "--quiet", "cloudflare", "--zone", "zone-denied",
                     "--fixture", str(fx), "--strict")
    assert code == 3


def test_daemon_status_stop_resume_audit(tmp_path, capsys, clean_project):
    cfg = tmp_path / "c.json"
    # host_audit off: it is covered by test_host and would only slow this CLI test (PowerShell on Windows)
    cfg.write_text(json.dumps({"scope": {"paths": [str(clean_project)]}, "alerts": {"console": False},
                               "schedule": {"tasks": {"host_audit": 0}}}))
    base = ["--config", str(cfg), "--state-dir", str(tmp_path / "st")]
    assert run(capsys, *base, "daemon", "--once")[0] == 0
    code, out, _ = run(capsys, *base, "status")
    assert code == 0 and json.loads(out)["audit_chain"]["ok"]
    assert run(capsys, *base, "stop", "--reason", "drill")[0] == 0
    _, out, _ = run(capsys, *base, "daemon", "--once")
    assert json.loads(out)["stopped"] is True
    assert run(capsys, *base, "resume")[0] == 0
    code, out, _ = run(capsys, *base, "audit", "verify")
    assert code == 0 and json.loads(out)["ok"]
    assert run(capsys, *base, "report", "--format", "md")[0] == 0
    assert run(capsys, *base, "doctor")[0] == 0


def test_fim_cli(tmp_path, capsys, clean_project):
    b = tmp_path / "b.json"
    st = str(tmp_path / "st")
    assert run(capsys, "--state-dir", st, "fim", "baseline", str(clean_project), "--baseline", str(b))[0] == 0
    (clean_project / "src" / "app.py").write_text("tampered")
    code, out, _ = run(capsys, "--state-dir", st, "--quiet", "fim", "check", str(clean_project), "--baseline", str(b),
                       "--fail-on", "medium")
    assert code == 1 and "FIM003" in out
