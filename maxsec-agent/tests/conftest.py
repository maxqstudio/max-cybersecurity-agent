from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))  # makes `harness.synthetic` importable

from harness.synthetic import build_clean_project, build_vulnerable_project  # noqa: E402

from maxsec.config import DEFAULT_CONFIG  # noqa: E402
from maxsec.policy import PolicyEngine  # noqa: E402


@pytest.fixture
def config_for():
    def make(*paths: Path, **scope) -> dict:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg["scope"]["paths"] = [str(p) for p in paths]
        for k, v in scope.items():
            cfg["scope"][k] = v
        cfg["alerts"]["console"] = False
        return cfg

    return make


@pytest.fixture
def vuln_project(tmp_path: Path):
    root = tmp_path / "vuln"
    root.mkdir()
    expected = build_vulnerable_project(root)
    return root, expected


@pytest.fixture
def clean_project(tmp_path: Path) -> Path:
    root = tmp_path / "clean"
    root.mkdir()
    build_clean_project(root)
    return root


@pytest.fixture
def policy_for(config_for):
    def make(*paths: Path, **scope) -> PolicyEngine:
        return PolicyEngine(config_for(*paths, **scope))

    return make
