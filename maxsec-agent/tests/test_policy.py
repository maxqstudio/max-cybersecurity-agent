import os
import sys

import pytest

from maxsec.policy import PolicyEngine, PolicyViolation, is_loopback_host
from maxsec.runner import FakeRunner, SafeRunner, scrubbed_env


def test_path_inside_scope_allowed(tmp_path, policy_for):
    (tmp_path / "a.txt").write_text("x")
    p = policy_for(tmp_path)
    assert p.check_path(tmp_path / "a.txt") == (tmp_path / "a.txt").resolve()


@pytest.mark.parametrize("rel", ["..", "../..", "sub/../../etc"])
def test_traversal_outside_scope_denied(tmp_path, policy_for, rel):
    scope = tmp_path / "scope"
    (scope / "sub").mkdir(parents=True)
    p = policy_for(scope)
    with pytest.raises(PolicyViolation):
        p.check_path(str(scope / rel))


def test_sibling_prefix_not_confused(tmp_path, policy_for):
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj-evil").mkdir()
    p = policy_for(tmp_path / "proj")
    with pytest.raises(PolicyViolation):
        p.check_path(tmp_path / "proj-evil")


def test_nul_byte_denied(tmp_path, policy_for):
    with pytest.raises(PolicyViolation):
        policy_for(tmp_path).check_path(str(tmp_path) + "\x00/etc/passwd")


def test_no_scope_denies_everything(tmp_path):
    with pytest.raises(PolicyViolation):
        PolicyEngine({"scope": {}}).check_path(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlink_escape_denied(tmp_path, policy_for):
    scope = tmp_path / "scope"
    scope.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top secret")
    os.symlink(outside, scope / "link.txt")
    with pytest.raises(PolicyViolation):
        policy_for(scope).check_path(scope / "link.txt")


def test_asset_allowlist(policy_for, tmp_path):
    p = policy_for(tmp_path, cloudflare_zones=["zone-1"])
    assert p.check_asset("cloudflare_zone", "zone-1") == "zone-1"
    for bad in ["zone-2", "../zone-1", "", "zone-1;rm", "-zone"]:
        with pytest.raises(PolicyViolation):
            p.check_asset("cloudflare_zone", bad)
    with pytest.raises(PolicyViolation):
        p.check_asset("aws_account", "zone-1")


def test_egress_rules(policy_for, tmp_path):
    p = policy_for(tmp_path)
    assert p.check_egress("https://api.cloudflare.com/client/v4/zones")
    for bad in ["http://api.cloudflare.com/x", "https://evil.example/x", "https://user:pw@api.cloudflare.com/"]:
        with pytest.raises(PolicyViolation):
            p.check_egress(bad)
    assert p.check_egress("http://127.0.0.1:11434", purpose="ai")
    with pytest.raises(PolicyViolation):
        p.check_egress("https://api.openai.com/v1", purpose="ai")


def test_cloud_ai_requires_opt_in_and_https(tmp_path, config_for):
    cfg = config_for(tmp_path)
    cfg["ai"]["allow_cloud"] = True
    p = PolicyEngine(cfg)
    assert p.check_egress("https://api.example.com/v1", purpose="ai")
    with pytest.raises(PolicyViolation):
        p.check_egress("http://api.example.com/v1", purpose="ai")


def test_loopback_detection():
    assert is_loopback_host("127.0.0.1") and is_loopback_host("::1") and is_loopback_host("localhost")
    assert not is_loopback_host("10.0.0.1") and not is_loopback_host("example.com") and not is_loopback_host(None)


def test_unknown_command_denied(tmp_path, policy_for):
    with pytest.raises(PolicyViolation):
        SafeRunner(policy_for(tmp_path)).run("bash -c 'id'")


def test_command_param_injection_denied(tmp_path, policy_for):
    p = policy_for(tmp_path)
    for bad in ["--output=/etc/passwd", "a\nb", ""]:
        with pytest.raises(PolicyViolation):
            p.check_command_param("osv.scan", "path", bad)
    with pytest.raises(PolicyViolation):
        p.check_command_param("osv.scan", "path", str(tmp_path.parent))
    with pytest.raises(PolicyViolation):
        p.check_command_param("osv.scan", "cmd", "x")


def test_missing_executable_is_unavailable_not_error(tmp_path, policy_for):
    r = SafeRunner(policy_for(tmp_path), which=lambda _: None).run("osv.scan", path=str(tmp_path))
    assert r.available is False and not r.ok


def test_env_scrubbed_of_credentials(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "x" * 40)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/sa.json")
    monkeypatch.setenv("GITHUB_TOKEN", "y" * 40)
    env = scrubbed_env()
    assert not any(k.upper() in ("CLOUDFLARE_API_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GITHUB_TOKEN")
                   for k in env)
    assert any(k.upper() == "PATH" for k in env)


def test_policy_decisions_are_audited(tmp_path, config_for):
    log = []
    p = PolicyEngine(config_for(tmp_path), audit=lambda *a: log.append(a))
    p.check_path(tmp_path)
    with pytest.raises(PolicyViolation):
        p.check_path(tmp_path.parent)
    assert [d for _, _, d, _ in log] == ["allow", "deny"]


def test_fake_runner_records_calls():
    r = FakeRunner({"x": (0, "out")})
    assert r.run("x").stdout == "out" and r.run("y").available is False
    assert [c[0] for c in r.calls] == ["x", "y"]
