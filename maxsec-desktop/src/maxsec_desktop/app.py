"""Desktop launcher.

On Windows the UI opens in a dedicated Microsoft Edge "app" window (Edge/WebView2 ships
with Windows 10 and 11), so the installer adds no browser engine and the runtime stays
dependency-free. The window uses its own profile under the state dir; closing it shuts
the local server down. If Edge is missing, the default browser is used and the server
exits after the UI stops pinging.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from maxsec_desktop import __version__
from maxsec_desktop.server import DesktopServer
from maxsec_desktop.service import DesktopService

IDLE_EXIT_SECONDS = 300  # browser fallback: exit when the UI has been gone this long


def _quiet_streams() -> None:
    # A windowed (no console) build has no stdout/stderr; anything that prints must not crash.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def find_edge() -> str | None:
    found = shutil.which("msedge")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if base:
            p = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if p.is_file():
                return str(p)
    return None


def app_window_command(edge: str, url: str, profile_dir: Path) -> list[str]:
    return [
        edge, f"--app={url}", f"--user-data-dir={profile_dir}", "--no-first-run", "--no-default-browser-check",
        "--disable-extensions", "--disable-sync", "--window-size=1400,900", "--disable-features=Translate",
    ]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="maxsec-desktop", description="MaxSec Desktop (Windows UI for the agent)")
    p.add_argument("--version", action="version", version=f"maxsec-desktop {__version__}")
    p.add_argument("--config", help="agent JSON config file")
    p.add_argument("--state-dir", help="state directory (default: same as the maxsec CLI)")
    p.add_argument("--port", type=int, default=0, help="loopback port (default: random)")
    p.add_argument("--no-window", action="store_true", help="only start the server and print the URL")
    p.add_argument("--url-file", help="with --no-window: also write the URL (with token) to this file")
    p.add_argument("--browser", action="store_true", help="open in the default browser instead of an app window")
    p.add_argument("--smoke-test", metavar="OUT_JSON",
                   help="start, call the local API once, write the result to OUT_JSON and exit (installer/CI check)")
    return p


def smoke_test(srv: DesktopServer, out: str) -> int:
    """Exercise the frozen app end to end: static UI, token check, API, catalog refusal."""
    import http.client
    import json

    def req(method: str, path: str, body: dict | None = None, token: bool = True) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30)
        headers = {"Host": f"127.0.0.1:{srv.port}"}
        if token:
            headers["X-MaxSec-Token"] = srv.token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        payload = r.read()
        conn.close()
        return r.status, payload

    checks = {
        "ui": req("GET", "/", token=False)[0] == 200,
        "app_js": req("GET", "/app.js", token=False)[0] == 200,
        "token_required": req("GET", "/api/status", token=False)[0] == 401,
        "status": req("GET", "/api/status")[0] == 200,
        "refuses_offensive": b"refuse_offensive" in req("POST", "/api/chat", {"text": "exploit this"})[1],
        "rejects_unknown_task": req("POST", "/api/tasks", {"task": "shell"})[0] == 422,
    }
    result = {"ok": all(checks.values()), "checks": checks, "version": __version__}
    Path(out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0 if result["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    _quiet_streams()
    args = _parser().parse_args(argv)
    svc = DesktopService(args.config, args.state_dir)
    srv = DesktopServer(svc, port=args.port)
    srv.start_background()
    try:
        if args.smoke_test:
            return smoke_test(srv, args.smoke_test)
        if args.no_window:
            print(srv.url, flush=True)
            if args.url_file:  # a windowed build has no stdout: CI reads the URL from here
                Path(args.url_file).write_text(srv.url, encoding="utf-8")
            while True:
                time.sleep(3600)
        edge = None if args.browser else find_edge()
        if edge:
            profile = svc.state_dir / "desktop-webview"
            profile.mkdir(exist_ok=True)
            opened = time.time()
            proc = subprocess.Popen(app_window_command(edge, srv.url, profile))  # noqa: S603 - fixed argv
            proc.wait()
            if time.time() - opened < 15:
                # Edge handed the window to an already-running instance of this profile, so the
                # process exit says nothing about the window: keep serving while the UI pings.
                _wait_idle(srv, grace=30)
        else:
            webbrowser.open(srv.url)
            _wait_idle(srv, grace=120)
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        svc.close()
    return 0


def _wait_idle(srv: DesktopServer, grace: float) -> None:
    start = time.time()
    while True:
        time.sleep(2)
        last = srv.last_ping or start
        limit = IDLE_EXIT_SECONDS if srv.last_ping else grace
        if time.time() - last > limit and time.time() - start > grace:
            return


if __name__ == "__main__":
    raise SystemExit(main())
