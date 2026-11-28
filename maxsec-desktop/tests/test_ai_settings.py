"""AI provider settings (run-settings panel): strict validation, local key storage, no leaks."""

from __future__ import annotations

import json
import os
import sys

import pytest

from maxsec_desktop import secretstore
from maxsec_desktop.secretstore import SecretStore
from maxsec_desktop.service import TaskRejected

KEY = "sk-live-abcdefghijklmnop1234"


def test_defaults_are_off_and_local(service):
    s = service.ai_settings()
    assert s["provider"] == "none" and s["api_key_set"] is False
    assert {p["id"] for p in s["presets"]} == {"off", "ollama", "llamacpp", "lmstudio", "cloud"}


@pytest.mark.parametrize("body, msg", [
    ({"provider": "gpt"}, "provider must be"),
    ({"provider": "ollama", "endpoint": "http://10.0.0.5:11434"}, "Ollama must run on this computer"),
    ({"provider": "openai_compatible", "endpoint": "https://api.example.com"}, "explicit consent"),
    ({"provider": "openai_compatible", "endpoint": "http://api.example.com", "allow_cloud": True}, "requires https"),
    ({"provider": "ollama", "endpoint": "http://user:pw@127.0.0.1:11434"}, "without credentials"),
    ({"provider": "ollama", "endpoint": "file:///etc/passwd"}, "plain http"),
    ({"provider": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "x; rm -rf /"}, "invalid model"),
    ({"timeout_seconds": 9999}, "timeout"),
    ({"allow_cloud": "yes"}, "true or false"),
    ({"history": {"ai_context_chars": 99999}}, "0..4000"),
    ({"history": {"evil": 1}}, "invalid history"),
    ({"surprise": 1}, "unknown setting"),
])
def test_invalid_settings_fail_closed(service, body, msg):
    with pytest.raises(TaskRejected, match=msg):
        service.update_ai_settings(body)
    assert service.ai_settings()["provider"] == "none"  # nothing was saved


def test_local_presets_are_accepted(service):
    for ep in ("http://127.0.0.1:11434", "http://localhost:8080", "http://127.0.0.1:1234"):
        prov = "ollama" if ep.endswith("11434") else "openai_compatible"
        s = service.update_ai_settings({"provider": prov, "endpoint": ep, "model": "qwen2.5:7b"})
        assert s["is_local"] and s["provider"] == prov


def test_cloud_key_is_stored_locally_and_never_returned(service):
    s = service.update_ai_settings({"provider": "openai_compatible", "endpoint": "https://api.openai.com",
                                    "model": "gpt-4o-mini", "allow_cloud": True, "api_key": KEY})
    assert s["api_key_set"] is True
    assert KEY not in json.dumps(s)
    assert KEY not in json.dumps(service.audit_tail(50))
    settings_file = service.state_dir / "desktop-settings.json"
    assert KEY not in settings_file.read_text(encoding="utf-8")
    raw = (service.state_dir / secretstore.FILE_NAME).read_bytes()
    if sys.platform == "win32":
        assert KEY.encode() not in raw  # DPAPI ciphertext
    assert service.base_config["ai"]["api_key_env"] == secretstore.ENV_NAME
    assert os.environ.get(secretstore.ENV_NAME) == KEY  # this process only
    from maxsec.runner import scrubbed_env
    assert secretstore.ENV_NAME not in scrubbed_env()  # never handed to child processes
    s = service.update_ai_settings({"clear_key": True})
    assert s["api_key_set"] is False and secretstore.ENV_NAME not in os.environ


@pytest.mark.parametrize("bad", ["", "a\nb", "x" * 600, "nul\x00byte"])
def test_secretstore_rejects_bad_keys(tmp_path, bad):
    with pytest.raises(ValueError):
        SecretStore(tmp_path).save(bad)


def test_secretstore_round_trip(tmp_path):
    st = SecretStore(tmp_path)
    st.save(KEY)
    assert SecretStore(tmp_path).load() == KEY
    assert st.scheme == ("dpapi" if sys.platform == "win32" else "file-0600")
    st.clear()
    assert not st.has_key()


def test_ai_test_and_triage_when_off(service):
    assert service.ai_test()["status"] == "unavailable"
    with pytest.raises(TaskRejected):
        service.ai_triage("0" * 40)
