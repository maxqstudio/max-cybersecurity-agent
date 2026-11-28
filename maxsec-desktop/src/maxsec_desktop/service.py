"""Desktop service layer: the only bridge between the UI and the MaxSec agent.

Everything the UI can do is a *typed task* from a closed catalog (``CATALOG``) with a
strict parameter schema. Targets are never free text from the chat box: scans only run
against folders the operator registered by hand (or that the config file already
scopes). The service adds no new capability over the `maxsec` CLI.
"""

from __future__ import annotations

import copy
import hashlib
import json
import platform
import queue
import re
import shutil
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from maxsec import __version__ as agent_version
from maxsec.agent import Agent
from maxsec.collectors import deps, firebase_rules, host, secrets, workflows
from maxsec.commands import KNOWN_TOOLS
from maxsec.config import default_state_dir, load_config
from maxsec.history import History
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity, utcnow
from maxsec.policy import PolicyViolation, current_platform, is_loopback_host
from maxsec.redact import redact_obj
from maxsec.report import RENDERERS, summary

from maxsec_desktop import __version__, secretstore
from maxsec_desktop.secretstore import SecretStore

TARGETS_FILE = "desktop-targets.json"
SETTINGS_FILE = "desktop-settings.json"
AI_KEYS = ("provider", "endpoint", "model", "timeout_seconds", "allow_cloud")
MODEL_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@\-]{0,127}")
AI_PRESETS = [
    {"id": "off", "provider": "none", "endpoint": "", "model": ""},
    {"id": "ollama", "provider": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "llama3.1:8b"},
    {"id": "llamacpp", "provider": "openai_compatible", "endpoint": "http://127.0.0.1:8080", "model": "local"},
    {"id": "lmstudio", "provider": "openai_compatible", "endpoint": "http://127.0.0.1:1234", "model": "local-model"},
    {"id": "cloud", "provider": "openai_compatible", "endpoint": "https://api.openai.com", "model": "gpt-4o-mini"},
]
SCAN_KINDS = ("secrets", "workflows", "firebase", "deps", "all")
MAX_JOBS_KEPT = 200
MAX_TARGETS = 64

# Closed task catalog. `params` maps each allowed parameter to its validator name.
CATALOG: dict[str, dict[str, Any]] = {
    "host_audit": {"category": "MONITOR", "params": {}},
    "scan": {"category": "STATIC_AUDIT", "params": {"kind": "scan_kind", "target_id": "target_id"}},
    "fim": {"category": "MONITOR", "params": {}},
    "cloudflare": {"category": "INVENTORY", "params": {}},
    "scheduler_tick": {"category": "MONITOR", "params": {}},
}

_SCANNERS = {
    "secrets": lambda a, p: secrets.scan_secrets(a.policy, p),
    "workflows": lambda a, p: workflows.scan_workflows(a.policy, p),
    "firebase": lambda a, p: firebase_rules.scan_firebase(a.policy, p),
    "deps": lambda a, p: deps.scan_deps(a.policy, p, a.runner),
}


class TaskRejected(Exception):
    """A request that is not a valid catalog task (rejected before anything runs)."""


@dataclass
class Job:
    id: str
    task: str
    params: dict[str, Any]
    state: str = "queued"  # queued | running | done | failed | cancelled
    created_at: str = field(default_factory=utcnow)
    started_at: str | None = None
    finished_at: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    session_id: str | None = None
    via: str = "ui"  # ui | chat | agent (an LLM tool call)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "task": self.task, "params": self.params, "state": self.state,
            "created_at": self.created_at, "started_at": self.started_at, "finished_at": self.finished_at,
            "result": self.result, "error": self.error, "via": self.via,
        }


def _target_id(path: str) -> str:
    return "t-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:10]


def _is_loopback_url(url: str) -> bool:
    try:
        return is_loopback_host(urlsplit(url).hostname)
    except ValueError:
        return False


def _is_drive_or_fs_root(p: Path) -> bool:
    return p.parent == p


class DesktopService:
    def __init__(self, config_path: str | None = None, state_dir: str | Path | None = None,
                 agent_factory=None, autostart_worker: bool = True) -> None:
        self.config_path = config_path
        self.file_config = load_config(config_path)
        self.state_dir = Path(state_dir or default_state_dir())
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.secrets = SecretStore(self.state_dir)
        self.base_config: dict[str, Any] = {}
        self._apply_settings()
        self._agent_factory = agent_factory or (lambda cfg, sd: Agent(cfg, sd))
        self._jobs: dict[str, Job] = {}
        self._order: list[str] = []
        self._lock = threading.RLock()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._seq = 0
        self._monitor_thread: threading.Thread | None = None
        self._monitor_stop = threading.Event()
        self._closed = False
        self._worker = threading.Thread(target=self._work, name="maxsec-desktop-worker", daemon=True)
        if autostart_worker:
            self._worker.start()

    # -- lifecycle ---------------------------------------------------------
    def close(self) -> None:
        self._closed = True
        self.set_monitoring(False)
        self._queue.put(None)

    def _agent(self, cfg: dict[str, Any] | None = None) -> Agent:
        return self._agent_factory(cfg or self._monitor_config(), self.state_dir)

    def _audit(self, action: str, target: str, decision: str, detail: str = "") -> None:
        with self._agent() as a:
            a.store.audit("operator", action, target, decision, detail)

    # -- AI / model settings (human-edited, stored locally) ----------------
    @property
    def _settings_path(self) -> Path:
        return self.state_dir / SETTINGS_FILE

    def _load_settings(self) -> dict[str, Any]:
        try:
            data = json.loads(self._settings_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _apply_settings(self) -> None:
        """Effective config = config file (or defaults) + settings saved from the desktop UI."""
        cfg = copy.deepcopy(self.file_config)
        cfg["alerts"]["console"] = False  # windowed app: no console
        saved = self._load_settings()
        if isinstance(saved.get("ai"), dict):
            cfg["ai"].update({k: v for k, v in saved["ai"].items() if k in AI_KEYS})
        if isinstance(saved.get("history"), dict):
            h = saved["history"]
            for k in ("ai_context", "ai_context_chars"):
                if k in h:
                    cfg["history"][k] = h[k]
            if isinstance(h.get("embeddings"), dict):
                cfg["history"]["embeddings"].update(
                    {k: v for k, v in h["embeddings"].items() if k in ("enabled", "model")})
        has_key = self.secrets.export_to_process()
        cfg["ai"]["api_key_env"] = secretstore.ENV_NAME if (has_key and cfg["ai"]["provider"] == "openai_compatible") \
            else self.file_config["ai"].get("api_key_env")
        self.base_config = cfg

    def ai_settings(self) -> dict[str, Any]:
        ai, hist = self.base_config["ai"], self.base_config["history"]
        return {
            "provider": ai["provider"], "endpoint": ai["endpoint"], "model": ai["model"],
            "timeout_seconds": ai["timeout_seconds"], "allow_cloud": bool(ai["allow_cloud"]),
            "api_key_set": self.secrets.has_key(), "key_storage": self.secrets.scheme,
            "is_local": _is_loopback_url(ai["endpoint"]),
            "history": {"ai_context": bool(hist.get("ai_context", True)),
                        "ai_context_chars": int(hist.get("ai_context_chars", 1200)),
                        "embeddings": {"enabled": bool(hist["embeddings"].get("enabled")),
                                       "model": hist["embeddings"].get("model", "nomic-embed-text")}},
            "presets": AI_PRESETS,
        }

    def update_ai_settings(self, body: dict[str, Any]) -> dict[str, Any]:
        """Validate and persist AI settings. Fail closed: nothing is saved if any field is invalid."""
        allowed = {"provider", "endpoint", "model", "timeout_seconds", "allow_cloud", "api_key", "clear_key", "history"}
        unknown = set(body) - allowed
        if unknown:
            raise TaskRejected(f"unknown setting(s): {sorted(unknown)}")
        cur = self.ai_settings()
        provider = body.get("provider", cur["provider"])
        if provider not in ("none", "ollama", "openai_compatible"):
            raise TaskRejected("provider must be none, ollama or openai_compatible")
        endpoint = str(body.get("endpoint", cur["endpoint"])).strip().rstrip("/")
        model = str(body.get("model", cur["model"])).strip()
        allow_cloud = body.get("allow_cloud", cur["allow_cloud"])
        timeout = body.get("timeout_seconds", cur["timeout_seconds"])
        if not isinstance(allow_cloud, bool):
            raise TaskRejected("allow_cloud must be true or false")
        if not isinstance(timeout, (int, float)) or not 5 <= float(timeout) <= 900:
            raise TaskRejected("timeout must be between 5 and 900 seconds")
        if not MODEL_RX.fullmatch(model or "x"):
            raise TaskRejected("invalid model name")
        if provider != "none":
            parts = urlsplit(endpoint)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
                    or parts.query or parts.fragment:
                raise TaskRejected("endpoint must be a plain http(s) URL without credentials")
            if not _is_loopback_url(endpoint):
                if provider == "ollama":
                    raise TaskRejected("Ollama must run on this computer (127.0.0.1 / localhost)")
                if not allow_cloud:
                    raise TaskRejected("a non-local endpoint needs explicit consent (allow cloud AI)")
                if parts.scheme != "https":
                    raise TaskRejected("cloud AI requires https")
        hist_in = body.get("history", {})
        if not isinstance(hist_in, dict) or set(hist_in) - {"ai_context", "ai_context_chars", "embeddings"}:
            raise TaskRejected("invalid history settings")
        hist = cur["history"]
        if "ai_context" in hist_in:
            if not isinstance(hist_in["ai_context"], bool):
                raise TaskRejected("ai_context must be true or false")
            hist["ai_context"] = hist_in["ai_context"]
        if "ai_context_chars" in hist_in:
            n = hist_in["ai_context_chars"]
            if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= 4000:
                raise TaskRejected("ai_context_chars must be 0..4000")
            hist["ai_context_chars"] = n
        if "embeddings" in hist_in:
            emb = hist_in["embeddings"]
            if not isinstance(emb, dict) or set(emb) - {"enabled", "model"}:
                raise TaskRejected("invalid embeddings settings")
            if "enabled" in emb:
                if not isinstance(emb["enabled"], bool):
                    raise TaskRejected("embeddings.enabled must be true or false")
                hist["embeddings"]["enabled"] = emb["enabled"]
            if "model" in emb:
                if not MODEL_RX.fullmatch(str(emb["model"])):
                    raise TaskRejected("invalid embedding model name")
                hist["embeddings"]["model"] = str(emb["model"])
        key = body.get("api_key")
        if key is not None and not isinstance(key, str):
            raise TaskRejected("api_key must be a string")
        if key:
            try:
                self.secrets.save(key)
            except ValueError as exc:
                raise TaskRejected(str(exc)) from exc
        if body.get("clear_key") is True:
            self.secrets.clear()
        doc = {"ai": {"provider": provider, "endpoint": endpoint, "model": model,
                      "timeout_seconds": float(timeout), "allow_cloud": allow_cloud},
               "history": hist}
        tmp = self._settings_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        tmp.replace(self._settings_path)
        self._apply_settings()
        where = "local" if _is_loopback_url(endpoint) else "cloud"
        key_state = "set" if self.secrets.has_key() else "none"
        self._audit("ai_settings", provider, "allow",
                    f"{where} endpoint {urlsplit(endpoint).hostname}, model {model}, key {key_state}")
        return self.ai_settings()

    def ai_test(self) -> dict[str, Any]:
        """Send one fixed synthetic finding through the policy-mediated triage gateway."""
        probe = Finding("TEST000", "Connection test (synthetic finding)", Severity.LOW, "desktop", "maxsec-desktop",
                        description="Synthetic finding used only to test the AI connection.",
                        remediation="No action needed.")
        started = time.time()
        with self._agent() as a:
            if a.ai.provider is None:
                return {"status": "unavailable", "detail": "AI is turned off", "ms": 0}
            t = a.ai.triage(probe)
            a.store.audit("operator", "ai_test", t.provider, "allow" if t.status == "ok" else "deny", t.status)
        return {"status": t.status, "provider": t.provider, "detail": t.detail, "summary": t.summary,
                "ms": int((time.time() - started) * 1000)}

    def ai_triage(self, fingerprint: str) -> dict[str, Any]:
        """INCIDENT_TRIAGE on one stored finding: redacted evidence + bounded local history context."""
        f = self.finding(fingerprint)
        if f is None:
            raise TaskRejected("finding not found")
        if self.stopped():
            raise TaskRejected("emergency stop is active: resume the agent first")
        finding = Finding.from_dict(f)
        with self._agent() as a:
            if a.ai.provider is None:
                raise TaskRejected("AI is turned off: choose a model in the settings panel")
            t = a.ai.triage(finding, context=a.ai_context(f"{finding.rule_id} {finding.title}"))
            a.store.add_triage(finding.fingerprint(), t.provider, t.status, t.summary, t.confidence)
        return redact_obj({"status": t.status, "provider": t.provider, "summary": t.summary, "priority": t.priority,
                           "confidence": t.confidence, "false_positive_likely": t.false_positive_likely,
                           "detail": t.detail})

    # -- targets (human-registered scope) ---------------------------------
    @property
    def _targets_path(self) -> Path:
        return self.state_dir / TARGETS_FILE

    def _registered(self) -> list[dict[str, str]]:
        try:
            data = json.loads(self._targets_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        out = []
        for t in data:
            if isinstance(t, dict) and isinstance(t.get("path"), str) and isinstance(t.get("name"), str):
                out.append({"id": _target_id(t["path"]), "name": t["name"][:80], "path": t["path"],
                            "source": "desktop"})
        return out

    def targets(self) -> list[dict[str, Any]]:
        out = [{"id": _target_id(p), "name": Path(p).name or p, "path": p, "source": "config"}
               for p in self.base_config["scope"]["paths"]]
        seen = {t["path"] for t in out}
        out += [t for t in self._registered() if t["path"] not in seen]
        for t in out:
            t["exists"] = Path(t["path"]).is_dir()
        return out

    def add_target(self, path: str, name: str | None = None) -> dict[str, Any]:
        if not isinstance(path, str) or not path.strip() or len(path) > 1024 or "\x00" in path:
            raise TaskRejected("invalid path")
        p = Path(path.strip()).expanduser()
        if not p.is_absolute():
            raise TaskRejected("path must be absolute")
        p = p.resolve()
        if not p.is_dir():
            raise TaskRejected("folder does not exist")
        if _is_drive_or_fs_root(p) or p == Path.home().resolve():
            raise TaskRejected("register a specific project folder, not a whole drive or home directory")
        reg = self._registered()
        if any(t["path"] == str(p) for t in self.targets()):
            raise TaskRejected("folder is already registered")
        if len(reg) >= MAX_TARGETS:
            raise TaskRejected("too many registered folders")
        label = (name or p.name or str(p)).strip()[:80]
        reg.append({"name": label, "path": str(p)})
        self._write_targets(reg)
        self._audit("register_target", str(p), "allow", label)
        return next(t for t in self.targets() if t["path"] == str(p))

    def remove_target(self, target_id: str) -> None:
        reg = self._registered()
        keep = [t for t in reg if t["id"] != target_id]
        if len(keep) == len(reg):
            raise TaskRejected("unknown target (config-file targets are edited in the config file)")
        self._write_targets(keep)
        removed = next(t for t in reg if t["id"] == target_id)
        self._audit("unregister_target", removed["path"], "allow")

    def _write_targets(self, reg: list[dict[str, str]]) -> None:
        data = [{"name": t["name"], "path": t["path"]} for t in reg]
        tmp = self._targets_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self._targets_path)

    def _resolve_target(self, target_id: Any) -> dict[str, Any]:
        for t in self.targets():
            if t["id"] == target_id:
                return t
        raise TaskRejected("unknown target: register the folder in Settings first")

    def _monitor_config(self) -> dict[str, Any]:
        cfg = copy.deepcopy(self.base_config)
        cfg["scope"]["paths"] = [t["path"] for t in self.targets() if t["exists"]]
        return cfg

    # -- tasks -------------------------------------------------------------
    def validate(self, task: Any, params: Any) -> dict[str, Any]:
        if not isinstance(task, str) or task not in CATALOG:
            raise TaskRejected(f"task {task!r} is not in the defensive task catalog")
        params = {} if params is None else params
        if not isinstance(params, dict):
            raise TaskRejected("params must be an object")
        spec = CATALOG[task]["params"]
        unknown = set(params) - set(spec)
        if unknown:
            raise TaskRejected(f"unknown parameter(s): {sorted(unknown)}")
        clean: dict[str, Any] = {}
        for key, kind in spec.items():
            if key not in params:
                raise TaskRejected(f"missing parameter: {key}")
            val = params[key]
            if kind == "scan_kind":
                if val not in SCAN_KINDS:
                    raise TaskRejected(f"scan kind must be one of {list(SCAN_KINDS)}")
            elif kind == "target_id":
                self._resolve_target(val)
            clean[key] = val
        return clean

    def submit(self, task: Any, params: Any = None, session_id: str | None = None, via: str = "ui") -> dict[str, Any]:
        clean = self.validate(task, params)
        if self.stopped():
            self._audit("task_submit", str(task), "deny", "emergency stop active")
            raise TaskRejected("emergency stop is active: resume the agent first")
        with self._lock:
            self._seq += 1
            job = Job(f"j{int(time.time())}-{self._seq}", task, clean, session_id=session_id, via=via)
            self._jobs[job.id] = job
            self._order.append(job.id)
            while len(self._order) > MAX_JOBS_KEPT:
                self._jobs.pop(self._order.pop(0), None)
        self._queue.put(job.id)
        return job.to_dict()

    def job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return j.to_dict() if j else None

    def jobs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            ids = self._order[-limit:][::-1]
            return [self._jobs[i].to_dict() for i in ids if i in self._jobs]

    def _work(self) -> None:
        while True:
            job_id = self._queue.get()
            if job_id is None:
                return
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None or job.state != "queued":
                    continue
                job.state, job.started_at = "running", utcnow()
            self.run_job(job)

    def run_job(self, job: Job) -> None:
        """Execute one validated job synchronously (the worker thread calls this)."""
        state, result, error = "failed", None, None
        try:
            if self.stopped():
                raise TaskRejected("emergency stop is active")
            res = self._execute(job.task, job.params)
            with self._agent() as a:
                a.store.heartbeat("desktop", "idle", f"last desktop task: {job.task}")  # not "ok": no staleness alarm
            state, result = "done", redact_obj(res)
        except (TaskRejected, PolicyViolation) as exc:
            error = str(exc)
        except Exception as exc:  # noqa: BLE001 - one failing task must not kill the worker
            error = f"{type(exc).__name__}: {exc}"
        # Write history *before* the job looks finished, so anyone who sees the final state
        # (UI, agent tool call, tests) also finds its history entry.
        self._record_job(job, state, result, error)
        with self._lock:
            job.state, job.result, job.error, job.finished_at = state, result, error, utcnow()

    def _record_job(self, job: Job, state: str, result: dict[str, Any] | None, error: str | None) -> None:
        sid = job.session_id
        data: dict[str, Any] = {"task": job.task, "params": job.params, "state": state, "job_id": job.id,
                                "via": job.via}
        if result:
            data["summary"] = result.get("summary")
            data["ingest"] = result.get("ingest")
            s = result.get("summary") or {}
            text = f"{job.task} {state}: {s.get('findings', 0)} finding(s) " + json.dumps(s.get("by_severity", {}))
        else:
            text = f"{job.task} {state}: {error or ''}"
        try:
            with self._history() as h:
                if h is None:
                    return
                if sid is None or h.session(sid) is None:
                    sid = h.daily_session("desktop")
                h.add(sid, "agent", "job_result", text, data)
        except Exception:  # noqa: BLE001,S110 - history is best effort
            pass

    def _execute(self, task: str, params: dict[str, Any]) -> dict[str, Any]:
        if task == "scheduler_tick":
            with self._agent() as a:
                res = a.tick()
            return {"tick": res, "reports": [], "summary": None, "ingest": None}
        if task == "scan":
            t = self._resolve_target(params["target_id"])
            cfg = copy.deepcopy(self.base_config)
            cfg["scope"]["paths"] = [t["path"]]
            kinds = [k for k in SCAN_KINDS if k != "all"] if params["kind"] == "all" else [params["kind"]]
            with self._agent(cfg) as a:
                reports = [_SCANNERS[k](a, t["path"]) for k in kinds]
                stats = a.ingest(reports, triage=True)
            return self._result(reports, stats, target=t["name"])
        with self._agent() as a:
            if task == "host_audit":
                reports = [host.audit_host(host.HostContext(a.runner, state_dir=str(a.state_dir)))]
            else:  # fim | cloudflare: scope comes from the config file only
                reports = a.run_task(task)
                if not reports:
                    raise TaskRejected(f"nothing configured for {task}: add it to the config file")
            stats = a.ingest(reports, triage=True)
        return self._result(reports, stats)

    @staticmethod
    def _result(reports: list[CollectorReport], stats: dict[str, int], target: str | None = None) -> dict[str, Any]:
        fs = sorted((f for r in reports for f in r.findings), key=lambda f: -f.severity.rank)
        return {
            "target": target,
            "summary": summary(reports),
            "ingest": stats,
            "reports": [{
                "collector": r.collector, "target": r.target, "coverage": r.coverage(),
                "checks": [{"check_id": c.check_id, "title": c.title, "status": c.status.value,
                            "detail": c.detail[:300], "findings": len(c.findings)} for c in r.checks],
            } for r in reports],
            "top_findings": [_finding_row(f.to_dict()) for f in fs[:8]],
        }

    # -- read models -------------------------------------------------------
    def stopped(self) -> bool:
        with self._agent() as a:
            return a.stopped()

    def status(self) -> dict[str, Any]:
        with self._agent() as a:
            st = redact_obj(a.status())
            all_open = a.store.list_findings()
            tasks = {name: a.store.task_state(name) for name in a.config["schedule"]["tasks"]}
        by_sev = {s.value: 0 for s in Severity}
        for f in all_open:
            by_sev[f.severity.value] += 1
        by_source: dict[str, int] = {}
        for f in all_open:
            by_source[f.source] = by_source.get(f.source, 0) + 1
        st["by_severity"] = by_sev
        st["by_source"] = by_source
        st["tasks"] = tasks
        st["schedule"] = self.base_config["schedule"]
        st["monitoring"] = self.monitoring()
        st["targets"] = len(self.targets())
        with self._lock:
            st["running_job"] = next((self._jobs[i].task for i in self._order
                                      if self._jobs.get(i) and self._jobs[i].state == "running"), None)
        return st

    def findings(self, min_severity: str = "info", include_resolved: bool = False) -> list[dict[str, Any]]:
        Severity.parse(min_severity)
        with self._agent() as a:
            rows = a.store.list_findings(min_severity, include_resolved=include_resolved)
            meta = {r["fingerprint"]: r for r in a.store.conn.execute(
                "SELECT fingerprint, first_seen, last_seen, occurrences FROM findings")}
        out = []
        for f in rows:
            d = _finding_row(f.to_dict())
            m = meta.get(d["fingerprint"])
            if m:
                d.update(first_seen=m["first_seen"], last_seen=m["last_seen"], occurrences=m["occurrences"])
            out.append(d)
        return redact_obj(out)

    def finding(self, fingerprint: str) -> dict[str, Any] | None:
        if not isinstance(fingerprint, str) or not fingerprint.isalnum() or len(fingerprint) > 64:
            return None
        with self._agent() as a:
            row = a.store.conn.execute(
                "SELECT data, status, first_seen, last_seen, occurrences FROM findings WHERE fingerprint=?",
                (fingerprint,)).fetchone()
            if row is None:
                return None
            data = json.loads(row["data"])
            data.update(status=row["status"], first_seen=row["first_seen"], last_seen=row["last_seen"],
                        occurrences=row["occurrences"])
            data["triage"] = a.store.triage_for(fingerprint)
        return redact_obj(data)

    def find_by_prefix(self, prefix: str) -> list[dict[str, Any]]:
        return [f for f in self.findings(include_resolved=True) if f["fingerprint"].startswith(prefix)]

    def audit_tail(self, n: int = 50) -> list[dict[str, Any]]:
        with self._agent() as a:
            return redact_obj(a.store.audit_rows(max(1, min(int(n), 500))))

    def verify_audit(self) -> dict[str, Any]:
        with self._agent() as a:
            ok, bad, rows = a.store.verify_audit_chain()
        return {"ok": ok, "rows": rows, "first_bad_id": bad}

    def system(self) -> dict[str, Any]:
        return {
            "desktop_version": __version__, "agent_version": agent_version, "platform": current_platform(),
            "os": platform.platform(), "python": sys.version.split()[0], "state_dir": str(self.state_dir),
            "config": self.config_path, "ai_provider": self.base_config["ai"]["provider"],
            "ai_model": self.base_config["ai"]["model"],
            "ai_cloud_allowed": self.base_config["ai"]["allow_cloud"],
            "tools": {t: bool(shutil.which(t)) for t in KNOWN_TOOLS},
            "cloudflare_zones": len(self.base_config["scope"]["cloudflare_zones"]),
            "fim_paths": len(self.base_config["fim"]["paths"]),
        }

    # -- history -----------------------------------------------------------
    def _history(self) -> _HistoryCtx:
        return _HistoryCtx(self)

    def history_ensure(self, session_id: Any) -> str | None:
        with self._history() as h:
            if h is None:
                return None
            if isinstance(session_id, str) and h.session(session_id) is not None:
                return session_id
            return h.new_session("desktop")

    def history_new(self) -> str | None:
        with self._history() as h:
            return None if h is None else h.new_session("desktop")

    def history_add(self, session_id: str | None, role: str, kind: str, text: str, data: Any = None) -> None:
        if session_id is None:
            return
        with self._history() as h:
            if h is not None:
                h.add(session_id, role, kind, text, data)

    def history_sessions(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._history() as h:
            return [] if h is None else h.sessions(limit)

    def history_messages(self, session_id: str) -> dict[str, Any]:
        with self._history() as h:
            if h is None or h.session(session_id) is None:
                raise TaskRejected("unknown history session")
            return {"session": h.session(session_id), "messages": h.messages(session_id)}

    def history_search(self, query: str) -> list[dict[str, Any]]:
        with self._history() as h:
            return [] if h is None else h.search(query, 30)

    def history_delete(self, session_id: str) -> bool:
        with self._history() as h:
            ok = False if h is None else h.delete_session(session_id)
        if ok:
            self._audit("history_delete", session_id, "allow")
        return ok

    def history_stats(self) -> dict[str, Any]:
        with self._history() as h:
            return {"enabled": False} if h is None else {"enabled": True, **h.stats()}

    def audit_refusal(self, text: str) -> None:
        self._audit("chat_refused", "chat", "deny", text[:200])

    # -- reports -----------------------------------------------------------
    def report(self, fmt: str) -> dict[str, Any]:
        if fmt not in RENDERERS:
            raise TaskRejected(f"format must be one of {sorted(RENDERERS)}")
        with self._agent() as a:
            reports = _reports_from_store(a)
            text = RENDERERS[fmt](reports)
            a.store.audit("operator", "report", fmt, "allow")
        ext = {"md": "md", "html": "html", "json": "json", "sarif": "sarif"}.get(fmt, fmt)
        out_dir = self.state_dir / "reports"
        out_dir.mkdir(exist_ok=True)
        path = out_dir / f"maxsec-report-{time.strftime('%Y%m%d-%H%M%S')}.{ext}"
        path.write_text(text, encoding="utf-8")
        return {"format": fmt, "path": str(path), "filename": path.name, "content": text,
                "summary": summary(reports)}

    # -- emergency stop / monitoring --------------------------------------
    def emergency_stop(self, reason: str = "desktop operator") -> dict[str, Any]:
        reason = (reason or "desktop operator")[:200]
        cancelled = 0
        with self._lock:
            for j in self._jobs.values():
                if j.state == "queued":
                    j.state, j.finished_at, j.error = "cancelled", utcnow(), "emergency stop"
                    cancelled += 1
        self.set_monitoring(False)
        with self._agent() as a:
            cancelled += a.emergency_stop(reason)
        return {"stopped": True, "cancelled": cancelled}

    def resume(self) -> dict[str, Any]:
        with self._agent() as a:
            a.resume()
        return {"stopped": False}

    def monitoring(self) -> bool:
        return self._monitor_thread is not None and self._monitor_thread.is_alive() and not self._monitor_stop.is_set()

    def set_monitoring(self, enabled: bool) -> bool:
        if enabled:
            if self.stopped():
                raise TaskRejected("emergency stop is active: resume the agent first")
            if not self.monitoring():
                self._monitor_stop.clear()
                self._monitor_thread = threading.Thread(target=self._monitor_loop, name="maxsec-monitor", daemon=True)
                self._monitor_thread.start()
                self._audit("monitoring_on", "agent", "allow")
        elif self.monitoring():
            self._monitor_stop.set()
            if not self._closed:
                self._audit("monitoring_off", "agent", "allow")
        return self.monitoring()

    def _monitor_loop(self) -> None:
        interval = float(self.base_config["schedule"].get("tick_seconds", 30))
        while not self._monitor_stop.is_set():
            try:
                with self._agent() as a:
                    if a.stopped():
                        break
                    a.tick()
            except Exception:  # noqa: BLE001,S110 - the agent records degraded state itself
                pass
            self._monitor_stop.wait(interval)
        self._monitor_stop.set()


class _HistoryCtx:
    def __init__(self, svc: DesktopService) -> None:
        self.svc = svc
        self.h: History | None = None

    def __enter__(self) -> History | None:
        cfg = self.svc.base_config.get("history", {})
        if cfg.get("enabled", True):
            self.h = History(self.svc.state_dir / "history.db", None, int(cfg.get("retention_days", 365)))
        return self.h

    def __exit__(self, *exc: object) -> None:
        if self.h is not None:
            self.h.close()


def _finding_row(d: dict[str, Any]) -> dict[str, Any]:
    keep = ("fingerprint", "rule_id", "title", "severity", "source", "target", "location", "line", "status",
            "remediation", "description")
    return {k: d.get(k) for k in keep}


def _reports_from_store(agent: Agent) -> list[CollectorReport]:
    by_key: dict[tuple[str, str], CollectorReport] = {}
    for c in agent.store.coverage():
        r = by_key.setdefault((c["source"], c["target"]), CollectorReport(c["source"], c["target"]))
        r.checks.append(CheckResult(c["check_id"], c["check_id"], CheckStatus(c["status"]), c["detail"] or ""))
    for f in agent.store.list_findings():
        r = by_key.setdefault((f.source, f.target), CollectorReport(f.source, f.target))
        bucket = next((c for c in r.checks if c.check_id == "stored"), None)
        if bucket is None:
            bucket = CheckResult("stored", "Stored findings", CheckStatus.FAIL)
            r.checks.append(bucket)
        bucket.findings.append(f)
    return [r.finish() for r in by_key.values()]
