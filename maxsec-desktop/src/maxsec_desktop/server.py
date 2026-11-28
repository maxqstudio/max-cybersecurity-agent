"""Loopback-only HTTP server for the desktop UI (stdlib ``http.server``).

Hardening (tested in tests/test_server.py):
- Binds 127.0.0.1 on a random port; never 0.0.0.0.
- Every /api call needs the per-launch random token in ``X-MaxSec-Token`` (constant-time
  compare). The token travels in the URL *fragment*, which browsers never send to servers.
- Host header must be the exact loopback origin (blocks DNS rebinding); a foreign Origin
  is rejected (blocks CSRF from other local sites); POST bodies must be small JSON objects.
- Strict CSP, no CORS headers, no-store caching; static files come from a fixed allowlist.
- ``/api/chat`` routes to the closed intent set in ``intents.py`` (no model). ``/api/agent/chat``
  streams the scoped LLM agent (``agentchat.py``): screened before inference, tools only from
  the closed catalog, egress through the policy engine.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from maxsec.policy import PolicyViolation

from maxsec_desktop import intents
from maxsec_desktop.agentchat import AgentChat, ChatError
from maxsec_desktop.service import CATALOG, SCAN_KINDS, DesktopService, TaskRejected

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),
    "/logo.svg": ("logo.svg", "image/svg+xml"),
}
MAX_BODY = 64 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
# Allowed JSON keys per POST route (unknown keys are rejected).
POST_SCHEMAS: dict[str, set[str]] = {
    "/api/tasks": {"task", "params"},
    "/api/chat": {"text", "session_id"},
    "/api/report": {"format"},
    "/api/stop": {"reason"},
    "/api/resume": set(),
    "/api/monitor": {"enabled"},
    "/api/targets": {"path", "name"},
    "/api/targets/remove": {"id"},
    "/api/history/new": set(),
    "/api/history/delete": {"session_id"},
    "/api/ai": {"provider", "endpoint", "model", "timeout_seconds", "allow_cloud", "api_key", "clear_key", "history"},
    "/api/ai/test": set(),
    "/api/triage": {"fingerprint"},
    "/api/agent/chat": {"text", "session_id"},
}


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class DesktopServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, service: DesktopService, port: int = 0, token: str | None = None) -> None:
        self.service = service
        self.token = token or secrets.token_urlsafe(32)
        self.last_ping = 0.0
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self.allowed_origins = {f"http://{h}" for h in self.allowed_hosts}

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/#t={self.token}"

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="maxsec-desktop-http", daemon=True)
        t.start()
        return t


class Handler(BaseHTTPRequestHandler):
    server: DesktopServer
    server_version = "MaxSecDesktop"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return  # no request logging (URLs may carry query text)

    # -- plumbing ----------------------------------------------------------
    def _headers(self, status: int, ctype: str, length: int | None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if length is None:
            self.send_header("Connection", "close")  # streamed body ends when the connection closes
            self.close_connection = True
        else:
            self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()

    def _json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _check_host(self) -> None:
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            raise ApiError(HTTPStatus.MISDIRECTED_REQUEST, "bad host")

    def _check_api(self) -> None:
        self._check_host()
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.allowed_origins:
            raise ApiError(HTTPStatus.FORBIDDEN, "cross-origin request refused")
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in ("same-origin", "none"):
            raise ApiError(HTTPStatus.FORBIDDEN, "cross-site request refused")
        tok = self.headers.get("X-MaxSec-Token", "")
        if not hmac.compare_digest(tok.encode("utf-8"), self.server.token.encode("utf-8")):
            raise ApiError(HTTPStatus.UNAUTHORIZED, "missing or invalid session token")

    def _body(self, route: str) -> dict[str, Any]:
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ApiError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "content-type must be application/json")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "bad content-length") from exc
        if length < 0 or length > MAX_BODY:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid JSON") from exc
        if not isinstance(data, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "JSON body must be an object")
        unknown = set(data) - POST_SCHEMAS[route]
        if unknown:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"unknown field(s): {sorted(unknown)}")
        return data

    def _guard(self, fn) -> None:
        try:
            fn()
        except ApiError as exc:
            self._json(exc.status, {"error": str(exc)})
        except (TaskRejected, PolicyViolation, ValueError) as exc:
            self._json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc), "rejected": True})
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to the client
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"internal error: {type(exc).__name__}"})

    # -- verbs -------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        self._guard(self._get)

    def do_POST(self) -> None:  # noqa: N802
        self._guard(self._post)

    def do_PUT(self) -> None:  # noqa: N802
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method not allowed"})

    do_DELETE = do_PATCH = do_PUT  # noqa: N815

    def do_OPTIONS(self) -> None:  # noqa: N802 - no CORS, ever
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method not allowed"})

    def _get(self) -> None:
        parts = urlsplit(self.path)
        path, qs = parts.path, parse_qs(parts.query)
        if not path.startswith("/api/"):
            self._check_host()
            if path not in STATIC_FILES:
                raise ApiError(HTTPStatus.NOT_FOUND, "not found")
            name, ctype = STATIC_FILES[path]
            body = (STATIC_DIR / name).read_bytes()
            self._headers(HTTPStatus.OK, ctype, len(body))
            self.wfile.write(body)
            return
        self._check_api()
        svc = self.server.service
        if path == "/api/ping":
            import time

            self.server.last_ping = time.time()
            return self._json(200, {"ok": True})
        if path == "/api/overview":
            return self._json(200, {"status": svc.status(), "jobs": svc.jobs(10), "targets": svc.targets()})
        if path == "/api/status":
            return self._json(200, svc.status())
        if path == "/api/catalog":
            return self._json(200, {"tasks": CATALOG, "scan_kinds": SCAN_KINDS})
        if path == "/api/targets":
            return self._json(200, svc.targets())
        if path == "/api/findings":
            sev = (qs.get("min") or ["info"])[0]
            resolved = (qs.get("resolved") or ["0"])[0] == "1"
            return self._json(200, svc.findings(sev, resolved))
        m = re.fullmatch(r"/api/findings/([0-9a-f]{6,64})", path)
        if m:
            f = svc.finding(m.group(1))
            if f is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "finding not found")
            return self._json(200, f)
        if path == "/api/jobs":
            return self._json(200, svc.jobs(50))
        m = re.fullmatch(r"/api/jobs/([A-Za-z0-9\-]{1,40})", path)
        if m:
            j = svc.job(m.group(1))
            if j is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "job not found")
            return self._json(200, j)
        if path == "/api/audit":
            n = int((qs.get("n") or ["100"])[0])
            return self._json(200, svc.audit_tail(n))
        if path == "/api/audit/verify":
            return self._json(200, svc.verify_audit())
        if path == "/api/system":
            return self._json(200, svc.system())
        if path == "/api/ai":
            return self._json(200, svc.ai_settings())
        if path == "/api/history":
            return self._json(200, {"sessions": svc.history_sessions(), "stats": svc.history_stats()})
        m = re.fullmatch(r"/api/history/([A-Za-z0-9\-]{1,40})", path)
        if m:
            return self._json(200, svc.history_messages(m.group(1)))
        if path == "/api/history-search":
            return self._json(200, svc.history_search((qs.get("q") or [""])[0][:200]))
        raise ApiError(HTTPStatus.NOT_FOUND, "not found")

    def _post(self) -> None:
        path = urlsplit(self.path).path
        self._check_api()
        if path not in POST_SCHEMAS:
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        body = self._body(path)
        svc = self.server.service
        if path == "/api/tasks":
            return self._json(202, svc.submit(body.get("task"), body.get("params")))
        if path == "/api/chat":
            return self._json(200, chat(svc, body.get("text"), body.get("session_id")))
        if path == "/api/report":
            return self._json(200, svc.report(str(body.get("format", "html"))))
        if path == "/api/stop":
            return self._json(200, svc.emergency_stop(str(body.get("reason") or "desktop operator")))
        if path == "/api/resume":
            return self._json(200, svc.resume())
        if path == "/api/monitor":
            enabled = body.get("enabled")
            if not isinstance(enabled, bool):
                raise ApiError(HTTPStatus.BAD_REQUEST, "enabled must be a boolean")
            return self._json(200, {"monitoring": svc.set_monitoring(enabled)})
        if path == "/api/targets":
            return self._json(201, svc.add_target(body.get("path"), body.get("name")))
        if path == "/api/targets/remove":
            svc.remove_target(str(body.get("id")))
            return self._json(200, {"ok": True})
        if path == "/api/ai":
            return self._json(200, svc.update_ai_settings(body))
        if path == "/api/ai/test":
            return self._json(200, svc.ai_test())
        if path == "/api/triage":
            return self._json(200, svc.ai_triage(str(body.get("fingerprint"))))
        if path == "/api/agent/chat":
            return self._agent_chat(svc, body)
        if path == "/api/history/new":
            return self._json(201, {"session_id": svc.history_new()})
        if path == "/api/history/delete":
            return self._json(200, {"ok": svc.history_delete(str(body.get("session_id")))})
        raise ApiError(HTTPStatus.NOT_FOUND, "not found")


    def _agent_chat(self, svc: DesktopService, body: dict[str, Any]) -> None:
        agent = getattr(self.server, "agent_chat", None) or AgentChat(svc)
        if not agent.available():
            raise ApiError(HTTPStatus.CONFLICT, "ai_off")
        if not isinstance(body.get("text"), str) or not body["text"].strip():
            raise ApiError(HTTPStatus.BAD_REQUEST, "text must be a non-empty string")
        self._headers(HTTPStatus.OK, "application/x-ndjson; charset=utf-8", None)
        alive = [True]

        def emit(ev: dict[str, Any]) -> None:
            if not alive[0]:
                return  # the window went away: finish the turn (history, audit) silently
            try:
                self.wfile.write((json.dumps(ev, ensure_ascii=False, default=str) + "\n").encode("utf-8"))
                self.wfile.flush()
            except OSError:
                alive[0] = False

        try:
            agent.run(body["text"], body.get("session_id"), emit)
        except (ChatError, TaskRejected, PolicyViolation, ValueError) as exc:
            emit({"type": "error", "code": "rejected", "message": str(exc)})
            emit({"type": "done"})
        except Exception as exc:  # noqa: BLE001 - headers are already sent: report in-band
            emit({"type": "error", "code": "internal", "message": f"internal error: {type(exc).__name__}"})
            emit({"type": "done"})


def chat(svc: DesktopService, text: Any, session_id: Any = None) -> dict[str, Any]:
    """Route one chat line to a closed intent. Returns a structured reply the UI renders."""
    if not isinstance(text, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "text must be a string")
    sid = svc.history_ensure(session_id)
    svc.history_add(sid, "operator", "command", text[: intents.MAX_TEXT])
    intent = intents.parse(text, svc.targets())
    reply: dict[str, Any] = {"intent": intent.to_dict(), "session_id": sid}
    k = intent.kind
    if k == "run":
        try:
            reply["job"] = svc.submit(intent.params["task"], intent.params["params"], session_id=sid)
        except TaskRejected as exc:
            reply["intent"] = {"kind": "rejected", "params": {"reason": str(exc)}}
    elif k == "status":
        reply["status"] = svc.status()
    elif k == "findings":
        rows = svc.findings(intent.params["min_severity"])
        reply["findings"] = rows[:15]
        reply["total"] = len(rows)
    elif k == "finding_detail":
        matches = svc.find_by_prefix(intent.params["prefix"])
        reply["finding"] = svc.finding(matches[0]["fingerprint"]) if len(matches) == 1 else None
        reply["matches"] = len(matches)
    elif k == "report":
        rep = svc.report(intent.params["format"])
        reply["report"] = {k2: rep[k2] for k2 in ("format", "path", "filename", "summary")}
    elif k == "stop":
        reply["result"] = svc.emergency_stop("desktop chat")
    elif k == "resume":
        reply["result"] = svc.resume()
    elif k == "verify_audit":
        reply["result"] = svc.verify_audit()
    elif k == "audit_tail":
        reply["audit"] = svc.audit_tail(10)
    elif k == "targets":
        reply["targets"] = svc.targets()
    elif k == "history_search":
        reply["hits"] = svc.history_search(intent.params["query"])[:8]
    elif k == "help":
        reply["targets"] = svc.targets()
    if reply["intent"]["kind"] in ("refuse_offensive", "rejected"):
        svc.audit_refusal(text)
    kind = "refusal" if reply["intent"]["kind"] in ("refuse_offensive", "rejected", "unknown") else "reply"
    svc.history_add(sid, "agent", kind, _reply_text(reply), _reply_data(reply))
    return reply


def _reply_text(reply: dict[str, Any]) -> str:
    k = reply["intent"]["kind"]
    if "job" in reply:
        j = reply["job"]
        return f"queued {j['task']} {json.dumps(j['params'])}"
    if k == "findings":
        top = "; ".join(f"{f['severity']} {f['rule_id']} {f['title']}" for f in reply["findings"][:5])
        return f"{reply['total']} open finding(s): {top}"
    if k == "report":
        return f"report {reply['report']['format']} -> {reply['report']['filename']}"
    return k.replace("_", " ")


def _reply_data(reply: dict[str, Any]) -> dict[str, Any]:
    d: dict[str, Any] = {"intent": reply["intent"]}
    if "job" in reply:
        d["task"] = reply["job"]["task"]
        d["job_id"] = reply["job"]["id"]
    if "report" in reply:
        d["summary"] = reply["report"]["summary"]
    return d
