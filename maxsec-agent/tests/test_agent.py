import json

from harness.synthetic import cloudflare_fixture

from maxsec.agent import Agent
from maxsec.ai.providers import MockProvider
from maxsec.alerts import Alerter
from maxsec.runner import FakeRunner


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _agent(tmp_path, cfg, clock=None, provider=None):
    return Agent(cfg, tmp_path / "state", runner=FakeRunner(), clock=clock or Clock(),
                 alerter=Alerter("high", console=False, jsonl_path=tmp_path / "state" / "alerts.jsonl"),
                 provider=provider)


def test_tick_runs_all_tasks_and_dedups(tmp_path, vuln_project, config_for):
    root, _ = vuln_project
    cfg = config_for(root)
    cfg["fim"]["paths"] = [str(root)]
    clock = Clock()
    with _agent(tmp_path, cfg, clock) as a:
        res = a.tick()
        tasks = {r["task"] for r in res["ran"]}
        assert {"host_audit", "secrets", "workflows", "firebase_rules", "deps", "fim"} <= tasks
        assert not [r for r in res["ran"] if "error" in r]
        n = len(a.store.list_findings())
        assert n > 10
        assert a.alerter.sent  # high/critical alerts emitted
        assert a.tick()["ran"] == []  # nothing due yet
        clock.t += 24 * 3600
        res2 = a.tick()
        assert all(r.get("new", 0) == 0 for r in res2["ran"] if r["task"] != "fim")  # deduplicated
        assert len(a.store.list_findings()) >= n
        st = a.status()
        assert st["audit_chain"]["ok"] and not st["emergency_stop"]


def test_fixed_issue_auto_resolves(tmp_path, vuln_project, config_for):
    root, _ = vuln_project
    cfg = config_for(root)
    clock = Clock()
    with _agent(tmp_path, cfg, clock) as a:
        a.tick()
        before = {f.rule_id for f in a.store.list_findings()}
        assert "SEC100" in before
        (root / ".env").unlink()
        clock.t += 24 * 3600
        a.tick()
        assert "SEC100" not in {f.rule_id for f in a.store.list_findings()}


def test_emergency_stop(tmp_path, clean_project, config_for):
    with _agent(tmp_path, config_for(clean_project)) as a:
        a.store.enqueue("secrets")
        assert a.emergency_stop("test") == 1
        assert a.tick() == {"stopped": True, "ran": []}
        assert a.status()["emergency_stop"]
        a.resume()
        assert a.tick()["ran"]


def test_task_failure_isolated_and_degraded_alert(tmp_path, clean_project, config_for, monkeypatch):
    with _agent(tmp_path, config_for(clean_project)) as a:
        orig = a.run_task

        def flaky(name):
            if name == "secrets":
                raise RuntimeError("collector crashed")
            return orig(name)

        monkeypatch.setattr(a, "run_task", flaky)
        res = a.tick()
        errs = [r for r in res["ran"] if "error" in r]
        assert [e["task"] for e in errs] == ["secrets"]
        assert len(res["ran"]) > 1  # other tasks still ran
        assert any(s["kind"] == "degraded" for s in a.alerter.sent)


def test_stale_heartbeat_reported(tmp_path, clean_project, config_for):
    clock = Clock()
    with _agent(tmp_path, config_for(clean_project), clock) as a:
        a.tick()
        clock.t += 3600
        assert any("stale" in d for d in a.status()["degraded"])


def test_cloudflare_task_with_fixture(tmp_path, config_for):
    fx = tmp_path / "cf.json"
    fx.write_text(json.dumps(cloudflare_fixture()))
    cfg = config_for(tmp_path, cloudflare_zones=["zone-bad", "zone-denied"], cloudflare_accounts=["acct-1"])
    cfg["cloudflare"]["fixture"] = str(fx)
    with _agent(tmp_path, cfg) as a:
        reports = a.run_task("cloudflare")
        assert len(reports) == 3
        a.ingest(reports)
        assert any(c["status"] == "unverified" for c in a.store.coverage())


def test_ai_triage_recorded_without_changing_severity(tmp_path, vuln_project, config_for):
    root, _ = vuln_project
    with _agent(tmp_path, config_for(root), provider=MockProvider()) as a:
        reports = a.run_task("workflows")
        a.ingest(reports)
        f = next(x for x in a.store.list_findings() if x.rule_id == "WF002" and x.severity.value == "critical")
        tri = a.store.triage_for(f.fingerprint())
        assert tri and tri[0]["status"] == "ok"


def test_unverified_run_does_not_resolve_findings(tmp_path, config_for):
    fx = tmp_path / "cf.json"
    data = cloudflare_fixture()
    fx.write_text(json.dumps(data))
    cfg = config_for(tmp_path, cloudflare_zones=["zone-bad"])
    cfg["cloudflare"]["fixture"] = str(fx)
    with _agent(tmp_path, cfg) as a:
        a.ingest(a.run_task("cloudflare"))
        before = len(a.store.list_findings())
        assert before > 0
        data["/zones/zone-bad/settings"] = {"__status__": 403}
        data["/zones/zone-bad/dns_records"] = {"__status__": 403}
        fx.write_text(json.dumps(data))
        a.ingest(a.run_task("cloudflare"))  # token lost permission: nothing observed
        assert len(a.store.list_findings()) == before
