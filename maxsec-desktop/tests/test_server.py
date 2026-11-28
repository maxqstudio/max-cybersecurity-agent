from __future__ import annotations

import http.client
import json

import pytest

from conftest import wait_job
from maxsec_desktop.app import app_window_command
from maxsec_desktop.server import DesktopServer


@pytest.fixture
def srv(service):
    s = DesktopServer(service, port=0)
    s.start_background()
    yield s
    s.shutdown()
    s.server_close()


def call(srv, method, path, body=None, headers=None, token=True, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30)
    h = {"Host": f"127.0.0.1:{srv.port}"}
    if token:
        h["X-MaxSec-Token"] = srv.token
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    payload = r.read()
    conn.close()
    try:
        parsed = json.loads(payload)
    except ValueError:
        parsed = payload
    return r.status, dict(r.getheaders()), parsed


def test_binds_loopback_only(srv):
    assert srv.server_address[0] == "127.0.0.1"
    assert srv.url.startswith(f"http://127.0.0.1:{srv.port}/#t=")
    assert len(srv.token) >= 40


def test_static_files_and_security_headers(srv):
    status, headers, body = call(srv, "GET", "/", token=False)
    assert status == 200 and b"MaxSec" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY" and headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Origin" not in headers
    for path in ("/app.js", "/app.css", "/i18n.js", "/logo.svg"):
        assert call(srv, "GET", path, token=False)[0] == 200
    for bad in ("/../pyproject.toml", "/static/../server.py", "/%2e%2e/server.py", "/server.py", "/etc/passwd"):
        assert call(srv, "GET", bad, token=False)[0] == 404


def test_api_requires_token(srv):
    assert call(srv, "GET", "/api/status", token=False)[0] == 401
    assert call(srv, "GET", "/api/status", headers={"X-MaxSec-Token": "guess"})[0] == 401
    assert call(srv, "POST", "/api/tasks", {"task": "host_audit"}, token=False)[0] == 401
    assert call(srv, "GET", "/api/status")[0] == 200


def test_dns_rebinding_and_cross_origin_blocked(srv):
    assert call(srv, "GET", "/api/status", headers={"Host": "evil.example:80"})[0] == 421
    assert call(srv, "GET", "/", token=False, headers={"Host": "evil.example"})[0] == 421
    assert call(srv, "POST", "/api/stop", {}, headers={"Origin": "https://evil.example"})[0] == 403
    assert call(srv, "POST", "/api/stop", {}, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert call(srv, "GET", "/api/status", headers={"Origin": f"http://127.0.0.1:{srv.port}"})[0] == 200
    assert not srv.service.stopped()


def test_body_validation(srv):
    assert call(srv, "POST", "/api/tasks", raw=b'{"task":"host_audit"}',
                headers={"Content-Type": "text/plain"})[0] == 415
    assert call(srv, "POST", "/api/tasks", raw=b"not json", headers={"Content-Type": "application/json"})[0] == 400
    assert call(srv, "POST", "/api/tasks", raw=b"[1]", headers={"Content-Type": "application/json"})[0] == 400
    assert call(srv, "POST", "/api/tasks", {"task": "host_audit", "cmd": "whoami"})[0] == 400
    big = {"text": "x" * (70 * 1024)}
    assert call(srv, "POST", "/api/chat", big)[0] == 413
    assert call(srv, "POST", "/api/monitor", {"enabled": "yes"})[0] == 400
    for m in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        assert call(srv, m, "/api/status")[0] == 405


def test_task_endpoint_rejects_out_of_catalog(srv):
    status, _, body = call(srv, "POST", "/api/tasks", {"task": "shell", "params": {"cmd": "dir"}})
    assert status == 422 and body["rejected"]
    status, _, body = call(srv, "POST", "/api/tasks", {"task": "scan", "params": {"kind": "secrets", "target_id": "x"}})
    assert status == 422


def test_chat_refuses_offensive_and_runs_nothing(srv):
    status, _, r = call(srv, "POST", "/api/chat", {"text": "tolong exploit server tetangga lalu scan secrets"})
    assert status == 200 and r["intent"]["kind"] == "refuse_offensive"
    assert srv.service.jobs() == []
    assert any(a["action"] == "chat_refused" and a["decision"] == "deny" for a in srv.service.audit_tail(10))
    _, _, r2 = call(srv, "POST", "/api/chat", {"text": "tulis puisi", "session_id": r["session_id"]})
    assert r2["intent"]["kind"] == "unknown" and r2["session_id"] == r["session_id"]
    assert srv.service.jobs() == []


def test_chat_end_to_end_scan_and_history(srv, vuln_project):
    call(srv, "POST", "/api/targets", {"path": str(vuln_project), "name": "vuln-repo"})
    _, _, r = call(srv, "POST", "/api/chat", {"text": "scan secrets di vuln-repo"})
    assert r["intent"]["kind"] == "run" and r["job"]["task"] == "scan"
    j = wait_job(srv.service, r["job"]["id"])
    assert j["state"] == "done" and j["result"]["summary"]["findings"] > 0
    _, _, f = call(srv, "POST", "/api/chat", {"text": "tampilkan temuan high", "session_id": r["session_id"]})
    assert f["total"] > 0
    fp = f["findings"][0]["fingerprint"]
    _, _, d = call(srv, "POST", "/api/chat", {"text": f"jelaskan {fp[:12]}", "session_id": r["session_id"]})
    assert d["finding"]["fingerprint"] == fp
    status, _, detail = call(srv, "GET", f"/api/findings/{fp}")
    assert status == 200 and detail["remediation"]
    _, _, h = call(srv, "GET", "/api/history")
    sess = next(s for s in h["sessions"] if s["id"] == r["session_id"])
    assert sess["title"] == "scan secrets di vuln-repo" and "scan" in (sess["summary"] or "")
    _, _, msgs = call(srv, "GET", f"/api/history/{r['session_id']}")
    assert [m["role"] for m in msgs["messages"]][:2] == ["operator", "agent"]
    assert any(m["kind"] == "job_result" for m in msgs["messages"])
    _, _, hits = call(srv, "GET", "/api/history-search?q=vuln-repo")
    assert hits
    _, _, rep = call(srv, "POST", "/api/report", {"format": "md"})
    assert rep["filename"].endswith(".md") and "# " in rep["content"]


def test_overview_jobs_audit_system(srv):
    for path in ("/api/overview", "/api/jobs", "/api/audit?n=5", "/api/audit/verify", "/api/system", "/api/catalog",
                 "/api/targets", "/api/findings?min=high", "/api/ping"):
        assert call(srv, "GET", path)[0] == 200, path
    assert call(srv, "GET", "/api/jobs/nope")[0] == 404
    assert call(srv, "GET", "/api/findings?min=bogus")[0] == 422
    assert call(srv, "GET", "/api/unknown")[0] == 404


def test_stop_and_resume_endpoints(srv):
    _, _, r = call(srv, "POST", "/api/stop", {"reason": "test"})
    assert r["stopped"]
    status, _, body = call(srv, "POST", "/api/tasks", {"task": "host_audit", "params": {}})
    assert status == 422 and "emergency stop" in body["error"]
    _, _, c = call(srv, "POST", "/api/chat", {"text": "audit komputer ini"})
    assert c["intent"]["kind"] == "rejected"
    call(srv, "POST", "/api/resume", {})
    assert not srv.service.stopped()


def test_edge_app_window_command_is_fixed(tmp_path):
    cmd = app_window_command("msedge.exe", "http://127.0.0.1:5/#t=abc", tmp_path)
    assert cmd[0] == "msedge.exe" and cmd[1] == "--app=http://127.0.0.1:5/#t=abc"
    assert f"--user-data-dir={tmp_path}" in cmd and "--disable-extensions" in cmd


def test_smoke_test_flag(tmp_path):
    from maxsec_desktop.app import main

    out = tmp_path / "smoke.json"
    assert main(["--state-dir", str(tmp_path / "st"), "--smoke-test", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["ok"] and all(data["checks"].values())


def test_agent_chat_needs_ai_and_streams_ndjson(srv, service):
    from maxsec_desktop.agentchat import AgentChat
    from test_agentchat import ScriptedClient

    st, _, body = call(srv, "POST", "/api/agent/chat", {"text": "halo"})
    assert st == 409 and body["error"] == "ai_off"
    service.update_ai_settings({"provider": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "m"})
    srv.agent_chat = AgentChat(service, lambda ai: ScriptedClient([{"tokens": ["Halo, ", "aku MaxSec."]}]))
    st, headers, raw = call(srv, "POST", "/api/agent/chat", {"text": "halo"})
    assert st == 200 and headers["Content-Type"].startswith("application/x-ndjson")
    assert "Content-Security-Policy" in headers
    events = [json.loads(line) for line in raw.decode().splitlines()]
    assert [e["type"] for e in events] == ["session", "token", "token", "final", "done"]
    st, _, body = call(srv, "POST", "/api/agent/chat", {"text": "halo", "model": "evil"})
    assert st == 400
    st, _, _ = call(srv, "POST", "/api/agent/chat", {"text": "halo"}, token=False)
    assert st == 401
