"""Prepare a demo state dir for the UI screenshot check.

Usage: python prep_demo.py STATE_DIR PROJECT_DIR [MODEL] [ENDPOINT]
Builds the synthetic vulnerable project (harness), registers it, runs a host audit and scan,
and configures the AI provider (Ollama) so the chat runs as the LLM agent.
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "maxsec-agent"))
from harness.synthetic import build_vulnerable_project  # noqa: E402

from maxsec_desktop.service import DesktopService  # noqa: E402

state, proj = Path(sys.argv[1]), Path(sys.argv[2])
model = sys.argv[3] if len(sys.argv) > 3 else "qwen2.5:7b"
endpoint = sys.argv[4] if len(sys.argv) > 4 else "http://127.0.0.1:11434"
proj.mkdir(parents=True, exist_ok=True)
if not any(proj.iterdir()):
    build_vulnerable_project(proj)
svc = DesktopService(None, state)
if not svc.targets():
    svc.add_target(str(proj), proj.name)
for task, params in (("host_audit", {}), ("scan", {"target_id": svc.targets()[0]["id"], "kind": "all"})):
    j = svc.submit(task, params)
    while svc.job(j["id"])["state"] in ("queued", "running"):
        time.sleep(0.2)
    print(task, svc.job(j["id"])["state"])
svc.update_ai_settings({"provider": "ollama", "endpoint": endpoint, "model": model, "timeout_seconds": 300})
svc.close()
