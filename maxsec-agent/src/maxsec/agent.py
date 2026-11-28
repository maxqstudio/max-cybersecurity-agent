"""Agent orchestrator: durable scheduler, ingestion, alerting, emergency stop, watchdog."""

from __future__ import annotations

import json
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from maxsec.ai.gateway import AIGateway
from maxsec.ai.providers import build_provider
from maxsec.alerts import Alerter
from maxsec.collectors import cloudflare, deps, fim, firebase_rules, host, secrets, workflows
from maxsec.history import History, build_embedder
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Severity
from maxsec.policy import PolicyEngine, PolicyViolation
from maxsec.runner import SafeRunner
from maxsec.store import Store

STOP_FILE = "EMERGENCY_STOP"
HEARTBEAT_STALE_SECONDS = 600


class Agent:
    def __init__(self, config: dict[str, Any], state_dir: str | Path, runner=None, clock=time.time,
                 alerter: Alerter | None = None, provider=None) -> None:
        self.config = config
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                self.state_dir.chmod(0o700)
            except OSError:
                pass
        self.store = Store(self.state_dir / "maxsec.db")
        self.policy = PolicyEngine(config, audit=self.store.audit_hook("policy"))
        self.runner = runner or SafeRunner(self.policy)
        self.clock = clock
        al = config.get("alerts", {})
        self.alerter = alerter or Alerter(
            al.get("min_severity", "high"), al.get("console", True),
            self.state_dir / "alerts.jsonl" if al.get("jsonl", True) else None,
        )
        self.ai = AIGateway(provider if provider is not None else build_provider(config.get("ai", {})), self.policy)
        hist = config.get("history", {})
        self.history: History | None = None
        if hist.get("enabled", True):
            self.history = History(self.state_dir / "history.db", build_embedder(hist),
                                   int(hist.get("retention_days", 365)))
        self._running = True

    def close(self) -> None:
        self.store.close()
        if self.history is not None:
            self.history.close()

    def ai_context(self, query: str) -> str | None:
        hist = self.config.get("history", {})
        if self.history is None or not hist.get("ai_context", True):
            return None
        return self.history.context_for(query, max_chars=int(hist.get("ai_context_chars", 1200))) or None

    def record(self, channel: str, kind: str, text: str, data: dict[str, Any] | None = None) -> None:
        """Append a run to today's rolling history session for `channel` (best effort)."""
        if self.history is None:
            return
        try:
            self.history.add(self.history.daily_session(channel), "agent", kind, text, data)
        except Exception:  # noqa: BLE001,S110 - history must never break monitoring
            pass

    def __enter__(self) -> Agent:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- emergency stop ----------------------------------------------------
    @property
    def stop_path(self) -> Path:
        return self.state_dir / STOP_FILE

    def stopped(self) -> bool:
        return self.stop_path.exists()

    def emergency_stop(self, reason: str = "operator") -> int:
        self.stop_path.write_text(reason, encoding="utf-8")
        n = self.store.cancel_pending()
        self.store.audit("operator", "emergency_stop", "agent", "allow", f"{reason}; cancelled {n} job(s)")
        return n

    def resume(self) -> None:
        if self.stop_path.exists():
            self.stop_path.unlink()
        self.store.audit("operator", "resume", "agent", "allow")

    # -- tasks -------------------------------------------------------------
    def run_task(self, name: str) -> list[CollectorReport]:
        scope = self.config["scope"]
        paths = scope.get("paths", [])
        reports: list[CollectorReport] = []
        if name == "host_audit":
            reports.append(host.audit_host(host.HostContext(self.runner, state_dir=str(self.state_dir))))
        elif name == "secrets":
            reports += [secrets.scan_secrets(self.policy, p) for p in paths]
        elif name == "workflows":
            reports += [workflows.scan_workflows(self.policy, p) for p in paths]
        elif name == "firebase_rules":
            reports += [firebase_rules.scan_firebase(self.policy, p) for p in paths]
        elif name == "deps":
            reports += [deps.scan_deps(self.policy, p, self.runner) for p in paths]
        elif name == "fim":
            reports += self._fim()
        elif name == "cloudflare":
            reports += self._cloudflare()
        else:
            raise PolicyViolation(f"unknown task {name!r}")
        return reports

    def _fim(self) -> list[CollectorReport]:
        out = []
        for p in self.config.get("fim", {}).get("paths", []):
            resolved = self.policy.check_path(p)
            key = Path(str(resolved)).as_posix().replace("/", "_").replace(":", "")[-120:]
            bpath = self.state_dir / "fim" / f"{key}.json"
            if not bpath.exists():
                fim.save_baseline(fim.build_baseline(self.policy, resolved), bpath)
                r = CollectorReport("fim", str(resolved))
                r.add(CheckResult("fim.drift", "File integrity vs baseline", CheckStatus.SKIPPED,
                                  "baseline created; drift checked from next run"))
                out.append(r.finish())
            else:
                out.append(fim.check_baseline(self.policy, resolved, json.loads(bpath.read_text("utf-8"))))
        return out

    def _cloudflare(self) -> list[CollectorReport]:
        cf = self.config.get("cloudflare", {})
        zones = self.config["scope"].get("cloudflare_zones", [])
        accounts = self.config["scope"].get("cloudflare_accounts", [])
        if not zones and not accounts:
            return []
        transport = (cloudflare.FixtureTransport.from_file(cf["fixture"]) if cf.get("fixture")
                     else cloudflare.ApiTransport(self.policy, cf.get("token_env", "CLOUDFLARE_API_TOKEN")))
        out = [cloudflare.audit_zone(self.policy, transport, z) for z in zones]
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out += [cloudflare.audit_account_logs(self.policy, transport, a, since) for a in accounts]
        return out

    # -- ingestion ---------------------------------------------------------
    def ingest(self, reports: list[CollectorReport], triage: bool = True) -> dict[str, int]:
        stats = {"new": 0, "seen": 0, "resolved": 0, "alerts": 0, "unverified": 0}
        for r in reports:
            new, seen = self.store.upsert_findings(r.findings)
            self.store.record_coverage(r.collector, r.target, r.checks)
            # Only auto-resolve when every check actually observed its target: a finding that
            # disappears because the source became unreachable is NOT fixed ("no data is not safe").
            if not any(c.status in (CheckStatus.UNVERIFIED, CheckStatus.ERROR) for c in r.checks):
                stats["resolved"] += self.store.resolve_missing(r.collector, r.target,
                                                               {f.fingerprint() for f in r.findings})
            stats["new"] += len(new)
            stats["seen"] += len(seen)
            stats["alerts"] += self.alerter.notify(new)
            bad = [c for c in r.checks if c.status in (CheckStatus.UNVERIFIED, CheckStatus.ERROR)]
            stats["unverified"] += len(bad)
            for c in bad:
                if c.status == CheckStatus.ERROR:
                    self.alerter.degraded(f"{r.collector}/{c.check_id}", c.detail)
            if triage and self.ai.provider is not None:
                for f in new:
                    if f.severity.rank >= Severity.MEDIUM.rank:
                        t = self.ai.triage(f, context=self.ai_context(f"{f.rule_id} {f.title}"))
                        self.store.add_triage(f.fingerprint(), t.provider, t.status, t.summary, t.confidence)
        return stats

    # -- scheduler ---------------------------------------------------------
    def schedule_due(self) -> list[str]:
        now = self.clock()
        due = []
        for name, minutes in self.config["schedule"]["tasks"].items():
            if not minutes:
                continue
            st = self.store.task_state(name)
            if (st is None or st["last_run"] is None or now - st["last_run"] >= minutes * 60) and \
                    not self.store.has_open_job(name):
                self.store.enqueue(name, now=now)
                due.append(name)
        return due

    def tick(self) -> dict[str, Any]:
        now = self.clock()
        if self.stopped():
            self.store.heartbeat("scheduler", "stopped", "emergency stop active", now)
            return {"stopped": True, "ran": []}
        self.schedule_due()
        ran = []
        while self._running and not self.stopped():
            job = self.store.lease(now=self.clock())
            if job is None:
                break
            name = job["kind"]
            try:
                reports = self.run_task(name)
                stats = self.ingest(reports)
                self.store.complete(job["id"])
                self.store.set_task_state(name, self.clock(), "ok", json.dumps(stats))
                ran.append({"task": name, **stats})
                self.record("scheduler", "task_result", f"{name}: {stats['new']} new, {stats['seen']} seen, "
                            f"{stats['resolved']} resolved, {stats['unverified']} unverified",
                            {"task": name, "ingest": stats})
            except Exception as exc:  # noqa: BLE001 - task isolation: one failure must not stop monitoring
                status = self.store.fail(job["id"], f"{type(exc).__name__}: {exc}", now=self.clock())
                self.store.set_task_state(name, self.clock(), "failed", str(exc))
                self.alerter.degraded(name, f"{type(exc).__name__}: {exc} (job {status})")
                ran.append({"task": name, "error": str(exc)})
        self.store.heartbeat("scheduler", "ok", f"ran {len(ran)} task(s)", self.clock())
        self.store.prune_audit(int(self.config.get("audit_retention_rows", 200000)))
        if self.history is not None:
            self.history.prune()
        return {"stopped": False, "ran": ran}

    def run_forever(self) -> None:
        interval = float(self.config["schedule"].get("tick_seconds", 30))

        def _stop(*_: object) -> None:
            self._running = False

        signal.signal(signal.SIGINT, _stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _stop)
        self.store.audit("agent", "daemon_start", "agent", "allow")
        while self._running:
            self.tick()
            slept = 0.0
            while self._running and slept < interval:
                time.sleep(min(1.0, interval - slept))
                slept += 1.0
        self.store.heartbeat("scheduler", "stopped", "daemon exited", self.clock())
        self.store.audit("agent", "daemon_stop", "agent", "allow")

    # -- status/watchdog ---------------------------------------------------
    def status(self) -> dict[str, Any]:
        now = self.clock()
        hbs = self.store.heartbeats()
        degraded = []
        for hb in hbs:
            age = now - hb["ts"]
            hb["age_seconds"] = round(age, 1)
            if hb["status"] == "ok" and age > HEARTBEAT_STALE_SECONDS:
                degraded.append(f"{hb['component']} heartbeat stale ({int(age)}s)")
        cov = self.store.coverage()
        unverified = [c for c in cov if c["status"] in ("unverified", "error")]
        ok, bad_id, rows = self.store.verify_audit_chain()
        if not ok:
            degraded.append(f"audit chain broken at row {bad_id}")
        if not hbs:
            degraded.append("agent has never run")
        return {
            "emergency_stop": self.stopped(),
            "heartbeats": hbs,
            "degraded": degraded,
            "open_findings": len(self.store.list_findings()),
            "coverage_gaps": len(unverified),
            "audit_chain": {"ok": ok, "rows": rows, "first_bad_id": bad_id},
            "dead_jobs": len(self.store.jobs("dead")),
        }
