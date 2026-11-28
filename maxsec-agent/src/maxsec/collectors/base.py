from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from maxsec.policy import PolicyEngine

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", ".tox", ".next", ".wrangler", ".firebase", "target", ".gradle", ".idea",
}
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 50_000


def walk_files(policy: PolicyEngine, root: str | Path, skip_dirs: set[str] = SKIP_DIRS) -> Iterator[Path]:
    """Yield regular files under root that remain inside policy scope.

    Symlinks are never followed; a symlinked file is yielded only if its target is in scope.
    """
    base = policy.check_path(root)
    if base.is_file():
        yield base
        return
    count = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink() and not policy.path_allowed(p):
                continue
            count += 1
            if count > MAX_FILES:
                return
            yield p


def read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str | None:
    """Return file text, or None for binary/oversized/unreadable files."""
    try:
        if path.stat().st_size > limit:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()
