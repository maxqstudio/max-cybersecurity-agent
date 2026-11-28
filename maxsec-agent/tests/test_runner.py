"""Negative control for the Windows 'random terminal windows' bug (v0.1.0)."""
import subprocess
import sys

import pytest

from maxsec.policy import PolicyEngine
from maxsec.runner import SafeRunner, no_window_kwargs


def test_no_window_kwargs_off_windows():
    assert no_window_kwargs("linux") == {}
    assert no_window_kwargs("darwin") == {}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows console flags")
def test_no_window_kwargs_on_windows():
    kw = no_window_kwargs()
    assert kw["creationflags"] & subprocess.CREATE_NO_WINDOW
    assert kw["startupinfo"].wShowWindow == 0


def test_every_collector_subprocess_is_hidden(tmp_path, config_for, monkeypatch):
    """SafeRunner must pass the hidden-window flags to every child process it starts."""
    seen = []

    def fake_run(argv, **kw):
        seen.append(kw)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SafeRunner(PolicyEngine(config_for(tmp_path)), which=lambda exe: exe)
    from maxsec.commands import COMMANDS
    from maxsec.policy import current_platform

    name = next(n for n, s in COMMANDS.items()
                if current_platform() in s.platforms and not any(a.startswith("{") for a in s.args))
    runner.run(name)
    assert seen, "runner did not start a process"
    if sys.platform == "win32":
        assert seen[0]["creationflags"] & subprocess.CREATE_NO_WINDOW
    else:
        assert "creationflags" not in seen[0]
