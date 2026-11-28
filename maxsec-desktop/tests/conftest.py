from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[2] / "maxsec-agent"
sys.path.insert(0, str(AGENT))  # harness.synthetic (fixtures shared with the agent tests)

from harness.synthetic import build_clean_project, build_vulnerable_project  # noqa: E402

from maxsec_desktop.service import DesktopService  # noqa: E402


@pytest.fixture
def vuln_project(tmp_path: Path) -> Path:
    root = tmp_path / "vuln-repo"
    root.mkdir()
    build_vulnerable_project(root)
    return root


@pytest.fixture
def clean_project(tmp_path: Path) -> Path:
    root = tmp_path / "clean-repo"
    root.mkdir()
    build_clean_project(root)
    return root


@pytest.fixture
def service(tmp_path: Path):
    svc = DesktopService(None, tmp_path / "state")
    yield svc
    svc.close()


def wait_job(svc: DesktopService, job_id: str, timeout: float = 60.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        j = svc.job(job_id)
        if j and j["state"] in ("done", "failed", "cancelled"):
            return j
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish")
