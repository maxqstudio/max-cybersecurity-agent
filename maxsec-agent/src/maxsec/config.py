"""Configuration loading. JSON is used (not TOML/YAML) so the runtime needs only the
standard library on every supported Python version."""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "scope": {
        # Filesystem roots the agent may read. Anything outside is denied.
        "paths": [],
        "cloudflare_zones": [],
        "cloudflare_accounts": [],
        "firebase_projects": [],
        "github_repos": [],
    },
    "ai": {
        # none | mock | ollama | openai_compatible
        "provider": "none",
        "endpoint": "http://127.0.0.1:11434",
        "model": "llama3.1:8b",
        "allow_cloud": False,
        "timeout_seconds": 60,
        "api_key_env": None,
    },
    "schedule": {
        "tick_seconds": 30,
        "tasks": {
            "host_audit": 60,
            "secrets": 360,
            "workflows": 360,
            "firebase_rules": 360,
            "deps": 720,
            "fim": 30,
            "cloudflare": 30,
        },
    },
    "fim": {"paths": []},
    "cloudflare": {"token_env": "CLOUDFLARE_API_TOKEN", "fixture": None},
    "alerts": {"min_severity": "high", "console": True, "jsonl": True},
    "history": {
        # Local session history (SQLite + FTS5) in the state dir. Only bounded, redacted
        # snippets are ever given to the (local) AI as context.
        "enabled": True,
        "retention_days": 365,
        "ai_context": True,
        "ai_context_chars": 1200,
        # Optional semantic recall. Off by default; endpoint must be loopback.
        "embeddings": {"enabled": False, "provider": "ollama", "endpoint": "http://127.0.0.1:11434",
                       "model": "nomic-embed-text", "timeout_seconds": 15},
    },
    "fail_on": "high",
    "audit_retention_rows": 200000,
}


def default_state_dir() -> Path:
    env = os.environ.get("MAXSEC_STATE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "maxsec"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "maxsec"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "maxsec"


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if path:
        p = Path(path)
        with p.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("config root must be a JSON object")
        unknown = set(data) - set(DEFAULT_CONFIG) - {"$schema", "comment"}
        if unknown:
            raise ValueError(f"unknown config keys: {sorted(unknown)}")
        cfg = _merge(cfg, data)
        # Relative scope paths are resolved against the config file location.
        cfg["scope"]["paths"] = [str((p.parent / sp).resolve()) for sp in cfg["scope"]["paths"]]
        cfg["fim"]["paths"] = [str((p.parent / sp).resolve()) for sp in cfg["fim"]["paths"]]
        if cfg["cloudflare"].get("fixture"):
            cfg["cloudflare"]["fixture"] = str((p.parent / cfg["cloudflare"]["fixture"]).resolve())
    return cfg
