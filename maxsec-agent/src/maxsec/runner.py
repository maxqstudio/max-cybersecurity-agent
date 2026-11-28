"""Sandboxed subprocess execution for allowlisted commands only.

- shell=False always, argv built from the fixed registry
- executables resolved once via PATH (or absolute path in the registry)
- environment scrubbed: cloud credentials are never inherited by child processes
- stdin closed, timeouts enforced, output size bounded
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from maxsec.policy import PolicyEngine

MAX_OUTPUT = 1_000_000
SAFE_ENV_KEYS = (
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP",
    "HOME", "USERPROFILE", "TZ", "PROGRAMDATA", "PROGRAMFILES", "PSMODULEPATH",
)


@dataclass
class RunResult:
    name: str
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    available: bool = True
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.available and not self.timed_out and self.error is None and self.returncode == 0


def scrubbed_env() -> dict[str, str]:
    env: dict[str, str] = {}
    upper = {k.upper(): k for k in os.environ}
    for key in SAFE_ENV_KEYS:
        real = upper.get(key)
        if real is not None:
            env[real] = os.environ[real]
    if sys.platform != "win32":
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
    return env


class SafeRunner:
    def __init__(self, policy: PolicyEngine, which: Callable[[str], str | None] = shutil.which) -> None:
        self.policy = policy
        self.which = which

    def resolve(self, executable: str) -> str | None:
        if os.path.isabs(executable):
            return executable if Path(executable).exists() else None
        return self.which(executable)

    def run(self, name: str, **params: str) -> RunResult:
        spec = self.policy.check_command(name)
        exe = self.resolve(spec.executable)
        if not exe:
            return RunResult(name, None, available=False, error=f"{spec.executable} not found")
        argv = [exe]
        for arg in spec.args:
            if arg.startswith("{") and arg.endswith("}"):
                key = arg[1:-1]
                if key not in params:
                    return RunResult(name, None, error=f"missing parameter {key}")
                argv.append(self.policy.check_command_param(name, key, params[key]))
            else:
                argv.append(arg)
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=spec.timeout,
                env=scrubbed_env(),
                encoding="utf-8",
                errors="replace",
                check=False,
                **no_window_kwargs(),
            )
        except subprocess.TimeoutExpired:
            return RunResult(name, None, timed_out=True, error="timeout")
        except OSError as exc:
            return RunResult(name, None, error=f"{type(exc).__name__}: {exc}")
        return RunResult(name, proc.returncode, proc.stdout[:MAX_OUTPUT], proc.stderr[:MAX_OUTPUT])


def no_window_kwargs(platform: str | None = None) -> dict:
    """On Windows, keep collectors (netsh, powershell, reg...) from flashing a console window.

    The desktop app is a GUI-subsystem exe with no console, so every console child would otherwise
    get its own visible terminal window.
    """
    if (platform or sys.platform) != "win32":
        return {}
    si = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW  # type: ignore[attr-defined]
    si.wShowWindow = 0  # SW_HIDE
    return {"creationflags": subprocess.CREATE_NO_WINDOW, "startupinfo": si}  # type: ignore[attr-defined]


class FakeRunner:
    """Deterministic runner for tests/harness: returns canned outputs, records calls."""

    def __init__(self, outputs: dict[str, RunResult | tuple[int, str]] | None = None, policy=None) -> None:
        self.outputs = outputs or {}
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.policy = policy

    def run(self, name: str, **params: str) -> RunResult:
        self.calls.append((name, params))
        if self.policy is not None:
            self.policy.check_command(name)
        out = self.outputs.get(name)
        if out is None:
            return RunResult(name, None, available=False, error="not available (fake)")
        if isinstance(out, RunResult):
            return out
        rc, text = out
        return RunResult(name, rc, text)
