"""Local, searchable history of agent sessions (desktop chat, CLI runs, scheduler).

Design goals:
- Everything stays on this machine: one SQLite file in the state directory, no service.
- Token-frugal AI context: instead of replaying whole conversations to the local model, the
  agent keeps a deterministic summary per session and retrieves only the few most relevant
  snippets (SQLite FTS5 / BM25) under a hard character budget (`context_for`).
- Optional semantic recall: embeddings from a *loopback-only* embedding endpoint (Ollama),
  stored as float32 blobs and ranked by cosine similarity. Off by default; when it is off
  or unavailable, keyword search keeps working.
- Stored text is redacted first (same redactor as findings) and treated as untrusted data.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import struct
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from maxsec.models import utcnow
from maxsec.policy import is_loopback_host
from maxsec.redact import redact_obj, redact_text

MAX_TEXT = 4000
MAX_DATA = 20000
SUMMARY_EVERY = 10  # refresh the stored session summary every N messages
EMBED_SCAN_LIMIT = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    message_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT,
    summary_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    role TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    data TEXT
);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id);
CREATE TABLE IF NOT EXISTS embeddings (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    model TEXT NOT NULL,
    dim INTEGER NOT NULL,
    vec BLOB NOT NULL
);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(text, content='messages', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, text) VALUES (new.id, new.text);
END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;
"""

ROLES = {"operator", "agent", "system"}
CHANNELS = {"desktop", "cli", "scheduler"}


class EmbeddingError(Exception):
    pass


class OllamaEmbedder:
    """Loopback-only embedding client. Refuses any non-local endpoint at construction."""

    def __init__(self, endpoint: str = "http://127.0.0.1:11434", model: str = "nomic-embed-text",
                 timeout: float = 15.0) -> None:
        parts = urlsplit(endpoint)
        if parts.scheme not in ("http", "https") or not is_loopback_host(parts.hostname):
            raise EmbeddingError("embedding endpoint must be a loopback address (history stays local)")
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout = timeout

    def embed(self, text: str) -> list[float]:
        body = json.dumps({"model": self.model, "prompt": text[:MAX_TEXT]}).encode("utf-8")
        req = urllib.request.Request(self.endpoint + "/api/embeddings", data=body,  # noqa: S310 - loopback only
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                data = json.loads(resp.read(4_000_000))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise EmbeddingError(f"embedding unavailable: {exc}") from exc
        vec = data.get("embedding") if isinstance(data, dict) else None
        if not isinstance(vec, list) or not vec or not all(isinstance(x, (int, float)) for x in vec):
            raise EmbeddingError("embedding response failed validation")
        return [float(x) for x in vec]


def build_embedder(hist_cfg: dict[str, Any]) -> OllamaEmbedder | None:
    emb = (hist_cfg or {}).get("embeddings") or {}
    if not emb.get("enabled"):
        return None
    if emb.get("provider", "ollama") != "ollama":
        raise ValueError("history.embeddings.provider must be 'ollama'")
    return OllamaEmbedder(emb.get("endpoint", "http://127.0.0.1:11434"), emb.get("model", "nomic-embed-text"),
                          float(emb.get("timeout_seconds", 15)))


def _pack(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def _unpack(blob: bytes, dim: int) -> list[float]:
    return list(struct.unpack(f"<{dim}f", blob))


def _cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def fts_query(text: str) -> str:
    """Turn arbitrary user text into a safe FTS5 query (quoted terms, OR-joined)."""
    terms = [t for t in re.findall(r"[\w\-\.]+", text.lower()) if len(t) >= 2][:12]
    return " OR ".join('"' + t.replace('"', "") + '"' for t in terms)


class History:
    def __init__(self, path: str | Path, embedder: OllamaEmbedder | None = None, retention_days: int = 365) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        try:
            self.conn.executescript(FTS_SCHEMA)
            self.fts = True
        except sqlite3.OperationalError:  # SQLite built without FTS5: fall back to LIKE search
            self.fts = False
        self.embedder = embedder
        self.retention_days = retention_days
        self.embed_errors = 0

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> History:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- writing -----------------------------------------------------------
    def new_session(self, channel: str = "desktop", title: str | None = None, session_id: str | None = None) -> str:
        if channel not in CHANNELS:
            raise ValueError(f"unknown history channel {channel!r}")
        sid = session_id or uuid.uuid4().hex[:16]
        now = utcnow()
        self.conn.execute(
            "INSERT OR IGNORE INTO sessions(id, channel, title, created_at, updated_at) VALUES (?,?,?,?,?)",
            (sid, channel, redact_text(title or "New session")[:120], now, now),
        )
        return sid

    def daily_session(self, channel: str) -> str:
        """One rolling session per channel per day (CLI runs, scheduler ticks)."""
        day = time.strftime("%Y-%m-%d")
        return self.new_session(channel, f"{channel} {day}", session_id=f"{channel}-{day}")

    def add(self, session_id: str, role: str, kind: str, text: str, data: Any = None) -> int:
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r}")
        clean = redact_text(str(text or ""))[:MAX_TEXT]
        blob = None
        if data is not None:
            blob = json.dumps(redact_obj(data), ensure_ascii=False, default=str)
            if len(blob) > MAX_DATA:
                blob = json.dumps({"truncated": True})
        now = utcnow()
        cur = self.conn.execute(
            "INSERT INTO messages(session_id, ts, role, kind, text, data) VALUES (?,?,?,?,?,?)",
            (session_id, now, role, kind[:40], clean, blob),
        )
        mid = int(cur.lastrowid)
        row = self.conn.execute("SELECT message_count, title FROM sessions WHERE id=?", (session_id,)).fetchone()
        if row is None:
            raise ValueError("unknown session")
        count = row["message_count"] + 1
        title = row["title"]
        if title == "New session" and role == "operator" and clean:
            title = clean[:80]
        self.conn.execute("UPDATE sessions SET updated_at=?, message_count=?, title=? WHERE id=?",
                          (now, count, title, session_id))
        if count % SUMMARY_EVERY == 0:
            self.summarize(session_id)
        if self.embedder is not None and clean:
            try:
                vec = self.embedder.embed(clean)
                self.conn.execute("INSERT OR REPLACE INTO embeddings(message_id, model, dim, vec) VALUES (?,?,?,?)",
                                  (mid, self.embedder.model, len(vec), _pack(vec)))
            except EmbeddingError:
                self.embed_errors += 1  # keyword search still works; never block history on embeddings
        return mid

    # -- summaries ---------------------------------------------------------
    def summarize(self, session_id: str) -> str:
        """Deterministic extractive summary (no model call, so it costs zero tokens)."""
        rows = self.conn.execute("SELECT role, kind, text, data FROM messages WHERE session_id=? ORDER BY id",
                                 (session_id,)).fetchall()
        tasks: Counter[str] = Counter()
        sev: Counter[str] = Counter()
        refused = 0
        asks: list[str] = []
        for r in rows:
            if r["role"] == "operator" and r["text"] and len(asks) < 3:
                asks.append(r["text"][:60])
            if r["kind"] == "refusal":
                refused += 1
            if r["data"]:
                try:
                    d = json.loads(r["data"])
                except ValueError:
                    continue
                if isinstance(d, dict):
                    if isinstance(d.get("task"), str):
                        tasks[d["task"]] += 1
                    bys = (d.get("summary") or {}).get("by_severity") if isinstance(d.get("summary"), dict) else None
                    if isinstance(bys, dict):
                        for k, v in bys.items():
                            if isinstance(v, int):
                                sev[k] += v
        parts = [f"{len(rows)} messages"]
        if asks:
            parts.append("asked: " + "; ".join(asks))
        if tasks:
            parts.append("tasks: " + ", ".join(f"{k} x{v}" for k, v in tasks.most_common()))
        hits = {k: v for k, v in sev.items() if v}
        if hits:
            order = ["critical", "high", "medium", "low", "info"]
            parts.append("findings seen: " + ", ".join(f"{k}={hits[k]}" for k in order if k in hits))
        if refused:
            parts.append(f"refused out-of-scope requests: {refused}")
        text = " | ".join(parts)[:600]
        self.conn.execute("UPDATE sessions SET summary=?, summary_count=? WHERE id=?", (text, len(rows), session_id))
        return text

    # -- reading -----------------------------------------------------------
    def sessions(self, limit: int = 50, channel: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM sessions"
        args: list[Any] = []
        if channel:
            q += " WHERE channel=?"
            args.append(channel)
        q += " ORDER BY updated_at DESC LIMIT ?"
        args.append(max(1, min(int(limit), 500)))
        out = []
        for r in self.conn.execute(q, args).fetchall():
            d = dict(r)
            if d["summary_count"] != d["message_count"] and d["message_count"]:
                d["summary"] = self.summarize(d["id"])
            out.append(d)
        return out

    def session(self, session_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        return dict(row) if row else None

    def messages(self, session_id: str, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM (SELECT * FROM messages WHERE session_id=? ORDER BY id DESC LIMIT ?) ORDER BY id",
            (session_id, max(1, min(int(limit), 2000))),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"]) if d["data"] else None
            out.append(d)
        return out

    def search(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        q = fts_query(query or "")
        if not q:
            return []
        if self.fts:
            rows = self.conn.execute(
                "SELECT m.id, m.session_id, m.ts, m.role, m.kind, m.text, s.title, "
                "snippet(messages_fts, 0, '[', ']', ' ... ', 16) AS snippet, bm25(messages_fts) AS score "
                "FROM messages_fts JOIN messages m ON m.id = messages_fts.rowid "
                "JOIN sessions s ON s.id = m.session_id WHERE messages_fts MATCH ? ORDER BY score LIMIT ?",
                (q, limit),
            ).fetchall()
            return [dict(r) for r in rows]
        terms = [t.strip('"') for t in q.split(" OR ")]
        cond = " OR ".join("lower(m.text) LIKE ?" for _ in terms)
        base = ("SELECT m.id, m.session_id, m.ts, m.role, m.kind, m.text, s.title, substr(m.text, 1, 160) AS snippet,"
                " 0 AS score FROM messages m JOIN sessions s ON s.id = m.session_id WHERE ")
        sql = base + cond + " ORDER BY m.id DESC LIMIT ?"  # noqa: S608 - cond is only fixed "?" placeholders
        rows = self.conn.execute(
            sql,
            (*[f"%{t}%" for t in terms], limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def semantic_search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        if self.embedder is None or not query.strip():
            return []
        try:
            qv = self.embedder.embed(query)
        except EmbeddingError:
            self.embed_errors += 1
            return []
        rows = self.conn.execute(
            "SELECT e.message_id, e.dim, e.vec, m.session_id, m.ts, m.role, m.kind, m.text FROM embeddings e "
            "JOIN messages m ON m.id = e.message_id WHERE e.model=? ORDER BY e.message_id DESC LIMIT ?",
            (self.embedder.model, EMBED_SCAN_LIMIT),
        ).fetchall()
        scored = []
        for r in rows:
            s = _cosine(qv, _unpack(r["vec"], r["dim"]))
            scored.append((s, r))
        scored.sort(key=lambda x: -x[0])
        return [{"id": r["message_id"], "session_id": r["session_id"], "ts": r["ts"], "role": r["role"],
                 "kind": r["kind"], "text": r["text"], "snippet": r["text"][:160], "score": round(s, 4)}
                for s, r in scored[:limit] if s > 0.3]

    def context_for(self, query: str, k: int = 3, max_chars: int = 1200) -> str:
        """Bounded, redacted recall for the local AI: a few relevant snippets, never whole sessions."""
        hits = self.search(query, limit=k * 2)
        if self.embedder is not None:
            seen = {h["id"] for h in hits}
            hits += [h for h in self.semantic_search(query, limit=k) if h["id"] not in seen]
        lines: list[str] = []
        used = 0
        for h in hits[: k * 2]:
            snippet = re.sub(r"\s+", " ", (h.get("snippet") or h["text"]))[:240]
            line = f"- [{h['ts'][:10]} {h['role']}/{h['kind']}] {snippet}"
            if used + len(line) > max_chars:
                break
            lines.append(line)
            used += len(line) + 1
        return redact_text("\n".join(lines))

    # -- maintenance -------------------------------------------------------
    def delete_session(self, session_id: str) -> bool:
        self.conn.execute("DELETE FROM messages WHERE session_id=?", (session_id,))
        cur = self.conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
        return cur.rowcount > 0

    def prune(self, now: float | None = None) -> int:
        if not self.retention_days:
            return 0
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime((now or time.time()) - self.retention_days * 86400))
        old = [r["id"] for r in self.conn.execute("SELECT id FROM sessions WHERE updated_at < ?", (cutoff,))]
        for sid in old:
            self.delete_session(sid)
        return len(old)

    def stats(self) -> dict[str, Any]:
        n_s = self.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        n_m = self.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        n_e = self.conn.execute("SELECT COUNT(*) FROM embeddings").fetchone()[0]
        size = self.path.stat().st_size if self.path.exists() else 0
        return {"sessions": n_s, "messages": n_m, "embeddings": n_e, "fts5": self.fts,
                "semantic": self.embedder is not None, "bytes": size, "retention_days": self.retention_days}
