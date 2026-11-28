from __future__ import annotations

from pathlib import Path

import pytest

from conftest import wait_job
from maxsec_desktop.service import CATALOG, DesktopService, TaskRejected


def test_catalog_is_closed(service):
    assert set(CATALOG) == {"host_audit", "scan", "fim", "cloudflare", "scheduler_tick"}
    for bad in ("shell", "exec", "http_get", "", None, 42, "host_audit; rm -rf /"):
        with pytest.raises(TaskRejected):
            service.validate(bad, {})


def test_params_are_strict(service, vuln_project):
    t = service.add_target(str(vuln_project))
    with pytest.raises(TaskRejected):
        service.validate("host_audit", {"extra": 1})
    with pytest.raises(TaskRejected):
        service.validate("scan", {"kind": "secrets"})  # missing target
    with pytest.raises(TaskRejected):
        service.validate("scan", {"kind": "nmap", "target_id": t["id"]})
    with pytest.raises(TaskRejected):
        service.validate("scan", {"kind": "secrets", "target_id": "t-unregistered"})
    with pytest.raises(TaskRejected):
        service.validate("scan", {"kind": "secrets", "target_id": t["id"], "path": "C:\\"})
    with pytest.raises(TaskRejected):
        service.validate("scan", "kind=secrets")


def test_target_registration_guards(service, tmp_path, vuln_project):
    with pytest.raises(TaskRejected):
        service.add_target("relative/path")
    with pytest.raises(TaskRejected):
        service.add_target(str(tmp_path / "missing"))
    with pytest.raises(TaskRejected):
        service.add_target(str(Path(tmp_path.anchor)))  # whole drive / filesystem root
    with pytest.raises(TaskRejected):
        service.add_target(str(Path.home()))
    with pytest.raises(TaskRejected):
        service.add_target("bad\x00path")
    t = service.add_target(str(vuln_project), "vuln")
    with pytest.raises(TaskRejected):
        service.add_target(str(vuln_project))  # duplicate
    assert [x["name"] for x in service.targets()] == ["vuln"]
    service.remove_target(t["id"])
    assert service.targets() == []
    with pytest.raises(TaskRejected):
        service.remove_target(t["id"])
    actions = [r["action"] for r in service.audit_tail(10)]
    assert "register_target" in actions and "unregister_target" in actions


def test_scan_finds_issues_and_stores_them(service, vuln_project):
    t = service.add_target(str(vuln_project))
    j = wait_job(service, service.submit("scan", {"kind": "all", "target_id": t["id"]})["id"])
    assert j["state"] == "done", j
    assert j["result"]["summary"]["findings"] > 0
    assert service.findings()
    st = service.status()
    assert st["open_findings"] > 0 and sum(st["by_severity"].values()) == st["open_findings"]
    fp = service.findings()[0]["fingerprint"]
    assert service.finding(fp)["fingerprint"] == fp
    assert service.finding("../../etc") is None


def test_scan_results_are_redacted(service, vuln_project):
    from harness.synthetic import fake_secrets

    t = service.add_target(str(vuln_project))
    j = wait_job(service, service.submit("scan", {"kind": "secrets", "target_id": t["id"]})["id"])
    blob = repr(j) + repr(service.findings()) + repr(service.history_search("secrets"))
    for value in fake_secrets().values():
        assert value not in blob


def test_clean_project_has_no_high_findings(service, clean_project):
    t = service.add_target(str(clean_project))
    j = wait_job(service, service.submit("scan", {"kind": "all", "target_id": t["id"]})["id"])
    by = j["result"]["summary"]["by_severity"]
    assert by["critical"] == 0 and by["high"] == 0


def test_emergency_stop_blocks_and_cancels(tmp_path, vuln_project):
    svc = DesktopService(None, tmp_path / "state", autostart_worker=False)
    t = svc.add_target(str(vuln_project))
    queued = svc.submit("scan", {"kind": "secrets", "target_id": t["id"]})
    res = svc.emergency_stop("test")
    assert res["stopped"] and res["cancelled"] >= 1
    assert svc.job(queued["id"])["state"] == "cancelled"
    with pytest.raises(TaskRejected):
        svc.submit("host_audit", {})
    with pytest.raises(TaskRejected):
        svc.set_monitoring(True)
    assert any(r["decision"] == "deny" for r in svc.audit_tail(20))
    svc.resume()
    assert svc.submit("host_audit", {})["state"] == "queued"
    svc.close()


def test_fim_and_cloudflare_need_config(service):
    j = wait_job(service, service.submit("cloudflare", {})["id"])
    assert j["state"] == "failed" and "config" in j["error"]


def test_report_written_to_state_dir(service, vuln_project):
    t = service.add_target(str(vuln_project))
    wait_job(service, service.submit("scan", {"kind": "secrets", "target_id": t["id"]})["id"])
    for fmt in ("html", "md", "json", "sarif"):
        r = service.report(fmt)
        p = Path(r["path"])
        assert p.is_file() and p.parent == service.state_dir / "reports"
        assert p.read_text(encoding="utf-8") == r["content"]
    with pytest.raises(TaskRejected):
        service.report("exe")


def test_job_results_land_in_history(service, vuln_project):
    t = service.add_target(str(vuln_project))
    sid = service.history_new()
    j = service.submit("scan", {"kind": "secrets", "target_id": t["id"]}, session_id=sid)
    wait_job(service, j["id"])
    msgs = service.history_messages(sid)["messages"]
    assert msgs and msgs[-1]["kind"] == "job_result" and msgs[-1]["data"]["task"] == "scan"
    assert service.history_search("scan")
    assert service.history_delete(sid) is True
    with pytest.raises(TaskRejected):
        service.history_messages(sid)


def test_history_disabled(tmp_path):
    import json

    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"history": {"enabled": False}}), encoding="utf-8")
    svc = DesktopService(str(cfg), tmp_path / "state")
    assert svc.history_ensure(None) is None
    assert svc.history_stats() == {"enabled": False}
    svc.close()


def test_monitoring_toggle(service):
    assert service.set_monitoring(True) is True
    assert service.status()["monitoring"] is True
    assert service.set_monitoring(False) is False
