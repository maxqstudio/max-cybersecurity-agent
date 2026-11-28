"""Deny-by-default policy engine.

Every filesystem read, cloud asset access, subprocess and network egress is mediated
here. Decisions are deterministic and never delegated to an AI model.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

AuditHook = Callable[[str, str, str, str], None]  # action, target, decision, detail

ASSET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,127}$")
ASSET_KINDS = {
    "cloudflare_zone": "cloudflare_zones",
    "cloudflare_account": "cloudflare_accounts",
    "firebase_project": "firebase_projects",
    "github_repo": "github_repos",
}
# Hosts the agent itself may contact (read-only APIs). AI endpoints are handled separately.
DEFAULT_EGRESS = {"api.cloudflare.com"}


class PolicyViolation(Exception):
    """Raised whenever a request falls outside the approved scope."""


@dataclass(frozen=True)
class CommandSpec:
    name: str
    executable: str
    args: tuple[str, ...] = ()
    platforms: tuple[str, ...] = ("linux", "darwin", "win32")
    timeout: float = 30.0
    description: str = ""


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def current_platform() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


class PolicyEngine:
    def __init__(
        self,
        config: dict[str, Any],
        commands: dict[str, CommandSpec] | None = None,
        audit: AuditHook | None = None,
    ) -> None:
        scope = config.get("scope", {})
        self.roots: list[Path] = [Path(p).resolve() for p in scope.get("paths", [])]
        self.assets: dict[str, set[str]] = {
            kind: set(scope.get(key, [])) for kind, key in ASSET_KINDS.items()
        }
        ai = config.get("ai", {})
        self.allow_cloud_ai = bool(ai.get("allow_cloud", False))
        self.ai_endpoint = ai.get("endpoint")
        self.egress = set(DEFAULT_EGRESS)
        if commands is None:
            from maxsec.commands import COMMANDS

            commands = COMMANDS
        self.commands = commands
        self._audit = audit

    # -- audit -------------------------------------------------------------
    def set_audit(self, hook: AuditHook | None) -> None:
        self._audit = hook

    def _record(self, action: str, target: str, decision: str, detail: str = "") -> None:
        if self._audit:
            self._audit(action, target, decision, detail)

    def _deny(self, action: str, target: str, reason: str) -> PolicyViolation:
        self._record(action, target, "deny", reason)
        return PolicyViolation(f"{action} denied for {target!r}: {reason}")

    # -- filesystem ----------------------------------------------------------
    def check_path(self, path: str | Path) -> Path:
        raw = str(path)
        if "\x00" in raw:
            raise self._deny("fs.read", raw.replace("\x00", "\\0"), "NUL byte in path")
        if not self.roots:
            raise self._deny("fs.read", raw, "no filesystem scope configured")
        resolved = Path(raw).resolve()  # follows symlinks: escapes via links are caught
        for root in self.roots:
            if resolved == root or _is_relative_to(resolved, root):
                self._record("fs.read", str(resolved), "allow", f"root={root}")
                return resolved
        raise self._deny("fs.read", str(resolved), "outside approved scope")

    def path_allowed(self, path: str | Path) -> bool:
        try:
            resolved = Path(path).resolve()
        except (OSError, RuntimeError):
            return False
        return any(resolved == r or _is_relative_to(resolved, r) for r in self.roots)

    # -- cloud assets ------------------------------------------------------
    def check_asset(self, kind: str, asset_id: str) -> str:
        if kind not in self.assets:
            raise self._deny("asset.access", f"{kind}:{asset_id}", "unknown asset kind")
        if not isinstance(asset_id, str) or not ASSET_ID.match(asset_id) or ".." in asset_id:
            raise self._deny("asset.access", f"{kind}:{asset_id!r}", "malformed asset id")
        if asset_id not in self.assets[kind]:
            raise self._deny("asset.access", f"{kind}:{asset_id}", "asset not registered in scope")
        self._record("asset.access", f"{kind}:{asset_id}", "allow")
        return asset_id

    # -- subprocess --------------------------------------------------------
    def check_command(self, name: str) -> CommandSpec:
        spec = self.commands.get(name)
        if spec is None:
            raise self._deny("exec", name, "command not in allowlist")
        if current_platform() not in spec.platforms:
            raise self._deny("exec", name, f"not allowed on {current_platform()}")
        self._record("exec", name, "allow", " ".join((spec.executable, *spec.args)))
        return spec

    def check_command_param(self, name: str, key: str, value: str) -> str:
        if not isinstance(value, str) or not value:
            raise self._deny("exec.param", f"{name}:{key}", "empty parameter")
        if value.startswith("-"):
            raise self._deny("exec.param", f"{name}:{key}", "option injection")
        if any(c in value for c in "\x00\r\n"):
            raise self._deny("exec.param", f"{name}:{key}", "control characters")
        if key == "path":
            return str(self.check_path(value))
        raise self._deny("exec.param", f"{name}:{key}", "unknown parameter")

    # -- network -----------------------------------------------------------
    def check_egress(self, url: str, purpose: str = "collector") -> str:
        parts = urlsplit(url)
        host = parts.hostname
        if parts.username or parts.password:
            raise self._deny("net.egress", url, "credentials in URL")
        if purpose == "ai":
            if is_loopback_host(host):
                if parts.scheme not in ("http", "https"):
                    raise self._deny("net.egress", url, "bad scheme")
                self._record("net.egress", f"{parts.scheme}://{host}:{parts.port}", "allow", "ai loopback")
                return url
            if not self.allow_cloud_ai:
                raise self._deny("net.egress", str(host), "cloud AI disabled (local-only policy)")
            if parts.scheme != "https":
                raise self._deny("net.egress", str(host), "cloud AI requires https")
            self._record("net.egress", str(host), "allow", "ai cloud (opt-in)")
            return url
        if parts.scheme != "https":
            raise self._deny("net.egress", url, "https required")
        if host not in self.egress:
            raise self._deny("net.egress", str(host), "host not in egress allowlist")
        self._record("net.egress", str(host), "allow", purpose)
        return url


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
