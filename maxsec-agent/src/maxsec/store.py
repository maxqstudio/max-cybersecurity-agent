"""Durable local state: SQLite in WAL mode.

Tables: findings (deduplicated by fingerprint), coverage, tamper-evident audit log
(hash chain), durable job queue with leases (crash recovery), heartbeats, task state,
AI triage annotations.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from maxsec.models import CheckResult, Finding, Severity, utcnow
from maxsec.redact import redact_obj, redact_text

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    location TEXT,
    line INTEGER,
    data TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'detected',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_findings_src ON findings(source, target);
CREATE TABLE IF NOT EXISTS coverage (
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    check_id TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT,
    ts TEXT NOT NULL,
    PRIMARY KEY (source, target, check_id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    run_after REAL NOT NULL,
    lease_until REAL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, run_after);
CREATE TABLE IF NOT EXISTS heartbeats (
    component TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    status TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS task_state (
    name TEXT PRIMARY KEY,
    last_run REAL,
    last_status TEXT,
    last_detail TEXT
);
CREATE TABLE IF NOT EXISTS triage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    ts TEXT NOT NULL,
    provider TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT,
    confidence REAL
);
"""

GENESIS = "0" * 64
MAX_ATTEMPTS = 5


def _chain_hash(prev: str, ts: str, actor: str, action: str, target: str, decision: str, detail: str) -> str:
    payload = "\x1f".join((prev, ts, actor, action, target, decision, detail))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), timeout=10, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        try:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- audit log ---------------------------------------------------------
    def audit(self, actor: str, action: str, target: str, decision: str, detail: str = "") -> None:
        ts = utcnow()
        target = redact_text(str(target))[:1000]
        detail = redact_text(str(detail))[:4000]
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            row = cur.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            h = _chain_hash(prev, ts, actor, action, target, decision, detail)
            cur.execute(
                "INSERT INTO audit_log(ts, actor, action, target, decision, detail, prev_hash, hash)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (ts, actor, action, target, decision, detail, prev, h),
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def audit_hook(self, actor: str = "policy"):
        def hook(action: str, target: str, decision: str, detail: str) -> None:
            self.audit(actor, action, target, decision, detail)

        return hook

    def verify_audit_chain(self) -> tuple[bool, int | None, int]:
        """Returns (ok, first_bad_id, rows_checked)."""
        prev: str | None = None
        n = 0
        for row in self.conn.execute("SELECT * FROM audit_log ORDER BY id"):
            n += 1
            if prev is not None and row["prev_hash"] != prev:
                return False, row["id"], n
            expected = _chain_hash(
                row["prev_hash"], row["ts"], row["actor"], row["action"], row["target"], row["decision"],
                row["detail"],
            )
            if expected != row["hash"]:
                return False, row["id"], n
            prev = row["hash"]
        return True, None, n

    def prune_audit(self, keep_rows: int) -> int:
        """Bounded audit trail. Chain stays verifiable from the oldest retained row."""
        row = self.conn.execute("SELECT MAX(id) AS m FROM audit_log").fetchone()
        if not row or row["m"] is None:
            return 0
        cutoff = row["m"] - keep_rows
        if cutoff <= 0:
            return 0
        cur = self.conn.execute("DELETE FROM audit_log WHERE id <= ?", (cutoff,))
        return cur.rowcount

    def audit_rows(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    # -- findings ----------------------------------------------------------
    def upsert_findings(self, findings: Iterable[Finding]) -> tuple[list[Finding], list[Finding]]:
        new: list[Finding] = []
        seen: list[Finding] = []
        now = utcnow()
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            for f in findings:
                fp = f.fingerprint()
                data = json.dumps(redact_obj(f.to_dict()), sort_keys=True)
                row = cur.execute("SELECT status FROM findings WHERE fingerprint=?", (fp,)).fetchone()
                if row is None:
                    cur.execute(
                        "INSERT INTO findings(fingerprint, rule_id, title, severity, source, target, location,"
                        " line, data, status, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (fp, f.rule_id, f.title, f.severity.value, f.source, f.target, f.location, f.line,
                         data, "detected", now, now),
                    )
                    new.append(f)
                else:
                    status = "detected" if row["status"] == "resolved" else row["status"]
                    cur.execute(
                        "UPDATE findings SET last_seen=?, occurrences=occurrences+1, data=?, status=?,"
                        " severity=? WHERE fingerprint=?",
                        (now, data, status, f.severity.value, fp),
                    )
                    (new if row["status"] == "resolved" else seen).append(f)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise
        return new, seen

    def resolve_missing(self, source: str, target: str, present: set[str]) -> int:
        rows = self.conn.execute(
            "SELECT fingerprint FROM findings WHERE source=? AND target=? AND status!='resolved'",
            (source, target),
        ).fetchall()
        gone = [r["fingerprint"] for r in rows if r["fingerprint"] not in present]
        for fp in gone:
            self.conn.execute("UPDATE findings SET status='resolved', last_seen=? WHERE fingerprint=?",
                              (utcnow(), fp))
        return len(gone)

    def list_findings(self, min_severity: str = "info", include_resolved: bool = False) -> list[Finding]:
        floor = Severity.parse(min_severity).rank
        q = "SELECT data, status FROM findings"
        if not include_resolved:
            q += " WHERE status != 'resolved'"
        out = []
        for row in self.conn.execute(q + " ORDER BY last_seen DESC"):
            f = Finding.from_dict(json.loads(row["data"]))
            f.status = row["status"]
            if f.severity.rank >= floor:
                out.append(f)
        out.sort(key=lambda f: -f.severity.rank)
        return out

    # -- coverage ----------------------------------------------------------
    def record_coverage(self, source: str, target: str, checks: Iterable[CheckResult]) -> None:
        now = utcnow()
        for c in checks:
            self.conn.execute(
                "INSERT INTO coverage(source, target, check_id, status, detail, ts) VALUES (?,?,?,?,?,?)"
                " ON CONFLICT(source, target, check_id) DO UPDATE SET status=excluded.status,"
                " detail=excluded.detail, ts=excluded.ts",
                (source, target, c.check_id, c.status.value, redact_text(c.detail)[:2000], now),
            )

    def coverage(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM coverage ORDER BY source, check_id")]

    # -- job queue ---------------------------------------------------------
    def enqueue(self, kind: str, payload: dict[str, Any] | None = None, delay: float = 0.0,
                now: float | None = None) -> int:
        now = time.time() if now is None else now
        ts = utcnow()
        cur = self.conn.execute(
            "INSERT INTO jobs(kind, payload, run_after, created_at, updated_at) VALUES (?,?,?,?,?)",
            (kind, json.dumps(payload or {}), now + delay, ts, ts),
        )
        return int(cur.lastrowid)

    def has_open_job(self, kind: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM jobs WHERE kind=? AND status IN ('pending','running') LIMIT 1", (kind,)
        ).fetchone()
        return row is not None

    def lease(self, lease_seconds: float = 600.0, now: float | None = None) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            row = cur.execute(
                "SELECT * FROM jobs WHERE (status='pending' AND run_after<=?)"
                " OR (status='running' AND lease_until IS NOT NULL AND lease_until<?)"
                " ORDER BY run_after, id LIMIT 1",
                (now, now),
            ).fetchone()
            if row is None:
                cur.execute("COMMIT")
                return None
            cur.execute(
                "UPDATE jobs SET status='running', attempts=attempts+1, lease_until=?, updated_at=? WHERE id=?",
                (now + lease_seconds, utcnow(), row["id"]),
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise
        job = dict(row)
        job["attempts"] += 1
        job["payload"] = json.loads(job["payload"])
        return job

    def complete(self, job_id: int) -> None:
        self.conn.execute("UPDATE jobs SET status='done', lease_until=NULL, updated_at=? WHERE id=?",
                          (utcnow(), job_id))

    def fail(self, job_id: int, error: str, now: float | None = None) -> str:
        now = time.time() if now is None else now
        row = self.conn.execute("SELECT attempts FROM jobs WHERE id=?", (job_id,)).fetchone()
        attempts = row["attempts"] if row else MAX_ATTEMPTS
        status = "dead" if attempts >= MAX_ATTEMPTS else "pending"
        backoff = min(3600.0, 30.0 * (2 ** max(0, attempts - 1)))
        self.conn.execute(
            "UPDATE jobs SET status=?, last_error=?, run_after=?, lease_until=NULL, updated_at=? WHERE id=?",
            (status, redact_text(error)[:2000], now + backoff, utcnow(), job_id),
        )
        return status

    def cancel_pending(self) -> int:
        cur = self.conn.execute(
            "UPDATE jobs SET status='cancelled', updated_at=? WHERE status IN ('pending','running')", (utcnow(),)
        )
        return cur.rowcount

    def jobs(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.conn.execute("SELECT * FROM jobs WHERE status=? ORDER BY id", (status,))
        else:
            rows = self.conn.execute("SELECT * FROM jobs ORDER BY id")
        return [dict(r) for r in rows]

    # -- heartbeats & task state ------------------------------------------
    def heartbeat(self, component: str, status: str, detail: str = "", now: float | None = None) -> None:
        self.conn.execute(
            "INSERT INTO heartbeats(component, ts, status, detail) VALUES (?,?,?,?)"
            " ON CONFLICT(component) DO UPDATE SET ts=excluded.ts, status=excluded.status, detail=excluded.detail",
            (component, time.time() if now is None else now, status, detail),
        )

    def heartbeats(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM heartbeats ORDER BY component")]

    def task_state(self, name: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM task_state WHERE name=?", (name,)).fetchone()
        return dict(row) if row else None

    def set_task_state(self, name: str, last_run: float, status: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO task_state(name, last_run, last_status, last_detail) VALUES (?,?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET last_run=excluded.last_run, last_status=excluded.last_status,"
            " last_detail=excluded.last_detail",
            (name, last_run, status, redact_text(detail)[:2000]),
        )

    # -- triage ------------------------------------------------------------
    def add_triage(self, fingerprint: str, provider: str, status: str, summary: str | None,
                   confidence: float | None) -> None:
        self.conn.execute(
            "INSERT INTO triage(fingerprint, ts, provider, status, summary, confidence) VALUES (?,?,?,?,?,?)",
            (fingerprint, utcnow(), provider, status, redact_text(summary or "")[:2000], confidence),
        )

    def triage_for(self, fingerprint: str) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM triage WHERE fingerprint=? ORDER BY id", (fingerprint,))
        return [dict(r) for r in rows]
