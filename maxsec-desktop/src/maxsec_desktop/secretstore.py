"""Local storage for the optional AI API key.

On Windows the key is encrypted with DPAPI (CryptProtectData, current-user scope), so the
file is useless on another account or machine. Elsewhere (development only; the desktop
app ships for Windows) it falls back to a 0600 file. The key is never returned to the UI,
never written to logs or history, and is only placed in this process's environment under
``ENV_NAME`` so the agent's provider can read it. Child processes never inherit it because
the agent's runner passes an allowlisted environment.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

ENV_NAME = "MAXSEC_DESKTOP_AI_KEY"
FILE_NAME = "desktop-secret.json"
_ENTROPY = b"maxsec-desktop-ai-key-v1"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b: bytes) -> Blob:
        buf = ctypes.create_string_buffer(b, len(b))
        return Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    src, ent, out = blob(data), blob(_ENTROPY), Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if protect:
        ok = fn(ctypes.byref(src), "maxsec", ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    else:
        ok = fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    if not ok:
        raise OSError("DPAPI call failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


class SecretStore:
    def __init__(self, state_dir: str | Path) -> None:
        self.path = Path(state_dir) / FILE_NAME

    @property
    def scheme(self) -> str:
        return "dpapi" if sys.platform == "win32" else "file-0600"

    def has_key(self) -> bool:
        return self.load() is not None

    def save(self, key: str) -> None:
        key = key.strip()
        if not key or len(key) > 512 or any(c in key for c in "\r\n\x00"):
            raise ValueError("invalid API key")
        raw = key.encode("utf-8")
        blob = _dpapi(raw, True) if self.scheme == "dpapi" else raw
        doc = {"scheme": self.scheme, "data": base64.b64encode(blob).decode("ascii")}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        if sys.platform != "win32":
            tmp.chmod(0o600)
        tmp.replace(self.path)

    def load(self) -> str | None:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            blob = base64.b64decode(doc["data"])
            if doc.get("scheme") == "dpapi":
                if sys.platform != "win32":
                    return None
                blob = _dpapi(blob, False)
            return blob.decode("utf-8")
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def clear(self) -> None:
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        os.environ.pop(ENV_NAME, None)

    def export_to_process(self) -> bool:
        """Expose the key to this process only (the agent's provider reads it by env name)."""
        key = self.load()
        if key:
            os.environ[ENV_NAME] = key
            return True
        os.environ.pop(ENV_NAME, None)
        return False
