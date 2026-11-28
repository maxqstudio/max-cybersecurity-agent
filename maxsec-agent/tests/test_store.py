import sqlite3

from maxsec.models import CheckResult, CheckStatus, Finding, Severity
from maxsec.store import MAX_ATTEMPTS, Store


def _f(rule="R1", line=1, sev=Severity.HIGH):
    return Finding(rule, "t", sev, "src", "tgt", location="a.py", line=line)


def test_dedup_and_resolve(tmp_path):
    with Store(tmp_path / "s.db") as s:
        new, seen = s.upsert_findings([_f(), _f(line=2)])
        assert len(new) == 2 and not seen
        new, seen = s.upsert_findings([_f()])
        assert not new and len(seen) == 1
        assert s.resolve_missing("src", "tgt", {_f().fingerprint()}) == 1
        assert len(s.list_findings()) == 1
        assert len(s.list_findings(include_resolved=True)) == 2
        new, _ = s.upsert_findings([_f(line=2)])  # regression re-opens
        assert len(new) == 1


def test_min_severity_filter(tmp_path):
    with Store(tmp_path / "s.db") as s:
        s.upsert_findings([_f("A", sev=Severity.LOW), _f("B", sev=Severity.CRITICAL)])
        assert [f.rule_id for f in s.list_findings("high")] == ["B"]


def test_audit_chain_and_tamper_detection(tmp_path):
    db = tmp_path / "s.db"
    with Store(db) as s:
        for i in range(5):
            s.audit("test", "act", f"t{i}", "allow", "d")
        assert s.verify_audit_chain() == (True, None, 5)
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_log SET decision='deny' WHERE id=3")
    con.commit()
    con.close()
    with Store(db) as s:
        ok, bad, _ = s.verify_audit_chain()
        assert not ok and bad == 3


def test_audit_deletion_in_middle_detected(tmp_path):
    db = tmp_path / "s.db"
    with Store(db) as s:
        for i in range(4):
            s.audit("test", "act", f"t{i}", "allow")
    con = sqlite3.connect(db)
    con.execute("DELETE FROM audit_log WHERE id=2")
    con.commit()
    con.close()
    with Store(db) as s:
        assert s.verify_audit_chain()[0] is False


def test_audit_prune_keeps_chain_valid(tmp_path):
    with Store(tmp_path / "s.db") as s:
        for i in range(10):
            s.audit("t", "a", str(i), "allow")
        assert s.prune_audit(4) == 6
        assert s.verify_audit_chain() == (True, None, 4)


def test_audit_redacts_secrets(tmp_path):
    with Store(tmp_path / "s.db") as s:
        s.audit("t", "a", "x", "allow", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123")  # maxsec:ignore
        assert "abcdefghijklmnopqrstuvwxyz0123" not in s.audit_rows()[0]["detail"]


def test_job_lease_crash_recovery_and_backoff(tmp_path):
    with Store(tmp_path / "s.db") as s:
        jid = s.enqueue("task", now=100)
        job = s.lease(lease_seconds=10, now=100)
        assert job["id"] == jid and job["attempts"] == 1
        assert s.lease(now=105) is None  # still leased
        job = s.lease(lease_seconds=10, now=200)  # worker "crashed": lease expired -> re-leased
        assert job["id"] == jid and job["attempts"] == 2
        assert s.fail(jid, "boom", now=200) == "pending"
        assert s.lease(now=201) is None  # backoff
        for _ in range(MAX_ATTEMPTS):
            j = s.lease(now=10**9)
            if j is None:
                break
            status = s.fail(j["id"], "boom", now=10**9 - 10**6)
        assert status == "dead"


def test_cancel_pending(tmp_path):
    with Store(tmp_path / "s.db") as s:
        s.enqueue("a")
        s.enqueue("b")
        assert s.cancel_pending() == 2 and s.lease() is None


def test_coverage_upsert(tmp_path):
    with Store(tmp_path / "s.db") as s:
        s.record_coverage("host", "h", [CheckResult("c1", "t", CheckStatus.UNVERIFIED, "no tool")])
        s.record_coverage("host", "h", [CheckResult("c1", "t", CheckStatus.PASS, "ok")])
        cov = s.coverage()
        assert len(cov) == 1 and cov[0]["status"] == "pass"
