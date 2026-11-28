from harness.synthetic import fake_secrets

from maxsec.redact import preview, redact_obj, redact_text


def test_all_fake_secrets_redacted():
    s = fake_secrets()
    text = " ".join([s["aws"], s["github"], s["google"], s["stripe"], f'api_key="{s["assign"]}"', s["pem_head"]])
    out = redact_text(text)
    for key in ("aws", "github", "google", "stripe", "assign"):
        assert s[key] not in out, key
    assert "PRIVATE KEY" not in out or "[REDACTED" in out


def test_bearer_and_query_tokens():
    out = redact_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345 url?token=supersecretvalue&x=1")  # maxsec:ignore
    assert "abcdefghijklmnopqrstuvwxyz012345" not in out and "supersecretvalue" not in out


def test_redact_obj_sensitive_keys():
    out = redact_obj({"password": "hunter2hunter2", "nested": {"api_key": "k" * 20}, "ok": "fine", "n": [1, 2]})
    assert out["password"] == "[REDACTED]" and out["nested"]["api_key"] == "[REDACTED]"
    assert out["ok"] == "fine" and out["n"] == [1, 2]


def test_preview_never_leaks_more_than_4_chars():
    assert preview("ABCDEFGHIJKLMNOP").startswith("ABCD") and "EFGH" not in preview("ABCDEFGHIJKLMNOP")
    assert preview("short") == "*****"
