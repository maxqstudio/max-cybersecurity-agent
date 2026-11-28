import json
from datetime import date

import pytest
from harness.synthetic import cloudflare_fixture, fake_secrets

from maxsec.collectors import cloudflare, deps, fim, firebase_rules, secrets, workflows
from maxsec.models import CheckStatus, Severity
from maxsec.policy import PolicyViolation
from maxsec.runner import FakeRunner


def _rules(report):
    return {f.rule_id for f in report.findings}


def test_secrets_detects_expected(vuln_project, policy_for):
    root, expected = vuln_project
    rep = secrets.scan_secrets(policy_for(root), root)
    assert set(expected["secrets"]) <= _rules(rep)
    dumped = json.dumps(rep.to_dict())
    for value in fake_secrets().values():
        if not value.startswith("-----"):
            assert value not in dumped  # evidence is redacted


def test_secrets_ignores_placeholders_suppressions_and_env_lookups(vuln_project, clean_project, policy_for):
    root, _ = vuln_project
    rep = secrets.scan_secrets(policy_for(root), root)
    lines = {(f.location, f.line) for f in rep.findings}
    assert ("src/config.py", 4) not in lines  # placeholder password
    assert ("src/config.py", 5) not in lines  # maxsec:ignore
    assert secrets.scan_secrets(policy_for(clean_project), clean_project).findings == []


def test_secrets_skips_binary(tmp_path, policy_for):
    (tmp_path / "b.bin").write_bytes(b"\x00\x01" + fake_secrets()["aws"].encode())
    assert secrets.scan_secrets(policy_for(tmp_path), tmp_path).findings == []


def test_workflows(vuln_project, clean_project, policy_for):
    root, expected = vuln_project
    rep = workflows.scan_workflows(policy_for(root), root)
    assert set(expected["workflows"]) <= _rules(rep)
    crit = [f for f in rep.findings if f.rule_id == "WF002"]
    assert crit and crit[0].severity == Severity.CRITICAL
    assert workflows.scan_workflows(policy_for(clean_project), clean_project).findings == []


def test_workflows_none_present_is_skipped(tmp_path, policy_for):
    rep = workflows.scan_workflows(policy_for(tmp_path), tmp_path)
    assert rep.checks[0].status == CheckStatus.SKIPPED


def test_firebase(vuln_project, clean_project, policy_for):
    root, expected = vuln_project
    rep = firebase_rules.scan_firebase(policy_for(root), root, today=date(2026, 11, 28))
    assert set(expected["firebase_rules"]) <= _rules(rep)
    fb001 = [f for f in rep.findings if f.rule_id == "FB001"]
    assert len(fb001) == 1 and fb001[0].severity == Severity.CRITICAL  # commented rule ignored
    assert [f for f in firebase_rules.scan_firebase(policy_for(clean_project), clean_project).findings
            if f.severity.rank >= Severity.LOW.rank] == []


def test_firebase_expired_test_mode_is_low():
    text = "service cloud.firestore { match /x/{d} { allow read: if request.time < timestamp.date(2020, 1, 1); } }"
    fs = firebase_rules.analyze_rules_text(text, "f.rules", "t", today=date(2026, 1, 1))
    assert [(f.rule_id, f.severity) for f in fs] == [("FB002", Severity.LOW)]


def test_firebase_allow_without_condition():
    fs = firebase_rules.analyze_rules_text("service x { allow read; }", "f.rules", "t")
    assert fs[0].rule_id == "FB001" and fs[0].severity == Severity.HIGH


def test_firebase_bad_json_is_unverified(tmp_path, policy_for):
    (tmp_path / "database.rules.json").write_text("{not json")
    rep = firebase_rules.scan_firebase(policy_for(tmp_path), tmp_path)
    assert any(c.status == CheckStatus.UNVERIFIED for c in rep.checks)


def test_deps(vuln_project, clean_project, policy_for):
    root, expected = vuln_project
    rep = deps.scan_deps(policy_for(root), root, FakeRunner())
    assert set(expected["deps"]) <= _rules(rep)
    vuln = next(c for c in rep.checks if c.check_id == "deps.vulnerabilities")
    assert vuln.status == CheckStatus.UNVERIFIED and "NOT performed" in vuln.detail
    assert deps.scan_deps(policy_for(clean_project), clean_project, FakeRunner()).findings == []


def test_osv_parser():
    out = json.dumps({"results": [{"source": {"path": "package-lock.json"}, "packages": [
        {"package": {"name": "lodash", "version": "4.17.15"}, "vulnerabilities": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]},
        {"package": {"name": "ok", "version": "1.0.0"}, "vulnerabilities": []},
    ]}]})
    res = deps.parse_osv(out, "t")
    assert len(res.findings) == 1 and res.findings[0].evidence["ids"] == ["GHSA-1", "GHSA-2"]
    assert deps.parse_osv("garbage", "t").status == CheckStatus.UNVERIFIED


def test_fim_drift(tmp_path, policy_for):
    (tmp_path / "a").write_text("1")
    (tmp_path / "b").write_text("2")
    p = policy_for(tmp_path)
    base = fim.build_baseline(p, tmp_path)
    (tmp_path / "a").write_text("changed")
    (tmp_path / "b").unlink()
    (tmp_path / "c").write_text("new")
    rep = fim.check_baseline(p, tmp_path, base)
    assert _rules(rep) == {"FIM001", "FIM002", "FIM003"}
    fim.save_baseline(base, tmp_path / "out" / "base.json")
    assert json.loads((tmp_path / "out" / "base.json").read_text())["files"]


def test_scanners_enforce_scope(tmp_path, policy_for):
    scope = tmp_path / "scope"
    scope.mkdir()
    p = policy_for(scope)
    for fn in (secrets.scan_secrets, workflows.scan_workflows, firebase_rules.scan_firebase):
        with pytest.raises(PolicyViolation):
            fn(p, tmp_path)


# ------------------------------------------------------------------ Cloudflare
@pytest.fixture
def cf_policy(policy_for, tmp_path):
    return policy_for(tmp_path, cloudflare_zones=["zone-good", "zone-bad", "zone-denied"],
                      cloudflare_accounts=["acct-1"])


def test_cloudflare_good_zone(cf_policy):
    t = cloudflare.FixtureTransport(cloudflare_fixture())
    rep = cloudflare.audit_zone(cf_policy, t, "zone-good")
    assert rep.findings == [] and all(c.status == CheckStatus.PASS for c in rep.checks)


def test_cloudflare_bad_zone_and_pagination(cf_policy):
    t = cloudflare.FixtureTransport(cloudflare_fixture())
    rep = cloudflare.audit_zone(cf_policy, t, "zone-bad")
    rules = _rules(rep)
    assert {"CF001", "CF002", "CF003", "CF004", "CF005", "CF006", "CF010"} <= rules
    ssl = next(f for f in rep.findings if f.rule_id == "CF001")
    assert ssl.severity == Severity.HIGH
    dns = [f for f in rep.findings if f.rule_id == "CF010"]
    assert len(dns) == 2  # page 2 read; TXT ignored
    assert next(f for f in dns if "origin" in f.title).severity == Severity.MEDIUM


def test_cloudflare_permission_denied_is_unverified_not_pass(cf_policy):
    t = cloudflare.FixtureTransport(cloudflare_fixture())
    rep = cloudflare.audit_zone(cf_policy, t, "zone-denied")
    assert {c.status for c in rep.checks} == {CheckStatus.UNVERIFIED}
    assert "lacks permission" in rep.checks[0].detail


def test_cloudflare_unregistered_zone_denied_before_any_request(cf_policy):
    t = cloudflare.FixtureTransport(cloudflare_fixture())
    with pytest.raises(PolicyViolation):
        cloudflare.audit_zone(cf_policy, t, "zone-other")
    assert t.calls == []


def test_cloudflare_audit_logs(cf_policy):
    t = cloudflare.FixtureTransport(cloudflare_fixture())
    rep = cloudflare.audit_account_logs(cf_policy, t, "acct-1", "2026-11-27T00:00:00Z")
    assert [f.evidence["action"] for f in rep.findings] == ["token_create"]


def test_cloudflare_api_transport_requires_token(cf_policy, monkeypatch):
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    rep = cloudflare.audit_zone(cf_policy, cloudflare.ApiTransport(cf_policy), "zone-good")
    assert all(c.status == CheckStatus.UNVERIFIED for c in rep.checks)
