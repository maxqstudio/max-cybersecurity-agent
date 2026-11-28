"""Host audit parsing for ALL platforms runs on every CI OS using recorded outputs."""

from maxsec.collectors import host
from maxsec.models import CheckStatus
from maxsec.runner import FakeRunner, RunResult

PROC_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1
   3: 0100007F:2CAA 0200007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 4 1
"""
PROC_TCP6 = """  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:2CAA 00000000000000000000000000000000:0000 0A 0
   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 0
"""


def files(mapping):
    return lambda p: mapping.get(p)


def ctx(platform, outputs=None, fs=None, modes=None, state_dir=None):
    return host.HostContext(
        FakeRunner(outputs or {}), platform=platform, read_file=files(fs or {}),
        stat_mode=lambda p: (modes or {}).get(p), glob_files=lambda pat: sorted(k for k in (fs or {})
                                                                                if k.startswith(pat.split("*")[0])),
        state_dir=state_dir, hostname="test",
    )


def by_id(report):
    return {c.check_id: c for c in report.checks}


def test_parse_proc_net_tcp():
    l4 = host.parse_proc_net_tcp(PROC_TCP)
    assert ("127.0.0.1", 3306) in l4 and ("0.0.0.0", 6379) in l4 and ("0.0.0.0", 22) in l4
    assert all(port != 11434 for _, port in l4)  # ESTABLISHED row ignored
    l6 = host.parse_proc_net_tcp(PROC_TCP6, v6=True)
    assert ("::", 11434) in l6 and ("::1", 3306) in l6


def test_linux_full_audit():
    fs = {
        "/proc/net/tcp": PROC_TCP, "/proc/net/tcp6": PROC_TCP6,
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
                                "PasswordAuthentication yes\nMatch User x\n  PermitEmptyPasswords yes\n",
        "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication no\n",
        "/etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n",  # maxsec:ignore
        "/proc/sys/kernel/randomize_va_space": "2\n",
    }
    rep = host.audit_host(ctx("linux", {
        "linux.ufw_status": (0, "Status: inactive\n"),
        "linux.lsblk_types": (0, "disk\npart\ncrypt\nlvm\n"),
    }, fs, modes={"/etc/shadow": 0o100644}))
    c = by_id(rep)
    assert c["host.firewall"].status == CheckStatus.FAIL
    assert c["host.disk_encryption"].status == CheckStatus.PASS
    rules = {f.rule_id for f in rep.findings}
    assert {"HOST001", "HOST010", "HOST020", "HOST030", "HOST031"} <= rules
    assert "HOST021" not in rules  # drop-in (first match) disables password auth
    assert "HOST022" not in rules  # Match block not global
    ports = {f.evidence["port"] for f in rep.findings if f.rule_id == "HOST010"}
    assert ports == {6379, 11434}  # loopback MySQL not flagged


def test_linux_no_tools_is_unverified_not_pass():
    rep = host.audit_host(ctx("linux"))
    c = by_id(rep)
    assert c["host.firewall"].status == CheckStatus.UNVERIFIED
    assert c["host.disk_encryption"].status == CheckStatus.UNVERIFIED
    assert c["host.listeners"].status == CheckStatus.UNVERIFIED
    assert c["host.sshd"].status == CheckStatus.SKIPPED


def test_linux_firewalld():
    rep = host.audit_host(ctx("linux", {"linux.firewalld_state": RunResult("x", 252, "not running\n")}))
    assert by_id(rep)["host.firewall"].status == CheckStatus.FAIL
    rep = host.audit_host(ctx("linux", {"linux.firewalld_state": (0, "running\n")}))
    assert by_id(rep)["host.firewall"].status == CheckStatus.PASS


LSOF = """COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
rapportd  512 me     4u  IPv4 0x1      0t0  TCP *:49152 (LISTEN)
redis-ser 600 me     6u  IPv4 0x2      0t0  TCP *:6379 (LISTEN)
ollama    700 me     3u  IPv4 0x3      0t0  TCP 127.0.0.1:11434 (LISTEN)
postgres  800 me     7u  IPv6 0x4      0t0  TCP [::1]:5432 (LISTEN)
"""


def test_macos_audit():
    rep = host.audit_host(ctx("darwin", {
        "darwin.lsof_listen": (0, LSOF),
        "darwin.alf_state": (0, "Firewall is disabled. (State = 0)\n"),
        "darwin.filevault": (0, "FileVault is On.\n"),
        "darwin.gatekeeper": (0, "assessments enabled\n"),
        "darwin.sip": (0, "System Integrity Protection status: disabled.\n"),
    }))
    c = by_id(rep)
    assert c["host.firewall"].status == CheckStatus.FAIL
    assert c["host.disk_encryption"].status == CheckStatus.PASS
    assert c["host.gatekeeper"].status == CheckStatus.PASS
    assert c["host.sip"].status == CheckStatus.FAIL
    assert {f.evidence["port"] for f in rep.findings if f.rule_id == "HOST010"} == {6379}


def test_macos_unknown_output_unverified():
    rep = host.audit_host(ctx("darwin", {"darwin.filevault": (0, "something new\n")}))
    assert by_id(rep)["host.disk_encryption"].status == CheckStatus.UNVERIFIED


NETSH = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Ok.
"""
NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1100
  TCP    127.0.0.1:6379         0.0.0.0:0              LISTENING       1200
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    10.0.0.5:50000         20.1.1.1:443           ESTABLISHED     1300
"""


def test_windows_audit():
    rep = host.audit_host(ctx("win32", {
        "win.firewall": (0, NETSH),
        "win.netstat": (0, NETSTAT),
        "win.defender": (0, '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"AntivirusSignatureAge":12}'),
        "win.bitlocker": (0, '{"ProtectionStatus":1,"VolumeStatus":1}'),
        "win.uac": (0, "\nHKEY_LOCAL_MACHINE\\...\\System\n    EnableLUA    REG_DWORD    0x0\n"),
        "win.smb1": (0, '{"EnableSMB1Protocol":false}'),
    }))
    c = by_id(rep)
    assert c["host.firewall"].status == CheckStatus.FAIL
    assert c["host.antimalware"].status == CheckStatus.FAIL
    assert c["host.disk_encryption"].status == CheckStatus.PASS
    assert c["host.uac"].status == CheckStatus.FAIL
    assert c["host.smb1"].status == CheckStatus.PASS
    assert {"HOST060", "HOST061", "HOST062"} <= {f.rule_id for f in rep.findings}
    assert {f.evidence["port"] for f in rep.findings if f.rule_id == "HOST010"} == {3389, 445}


def test_windows_non_admin_unverified():
    rep = host.audit_host(ctx("win32", {"win.bitlocker": RunResult("x", 1, "", "Access denied")}))
    c = by_id(rep)
    assert c["host.disk_encryption"].status == CheckStatus.UNVERIFIED
    assert c["host.firewall"].status == CheckStatus.UNVERIFIED


def test_state_dir_permissions():
    rep = host.audit_host(ctx("linux", modes={"/s": 0o40755}, state_dir="/s"))
    assert by_id(rep)["host.state_dir"].status == CheckStatus.FAIL
    rep = host.audit_host(ctx("linux", modes={"/s": 0o40700}, state_dir="/s"))
    assert by_id(rep)["host.state_dir"].status == CheckStatus.PASS


def test_broken_check_reports_error_not_pass(monkeypatch):
    def boom(ctx, target):
        raise RuntimeError("bug")

    monkeypatch.setattr(host, "check_aslr", boom)
    rep = host.audit_host(ctx("linux"))
    assert any(c.status == CheckStatus.ERROR for c in rep.checks)


def test_real_host_audit_runs_on_this_os(tmp_path, config_for):
    """Smoke test against the real machine (each CI runner OS)."""
    from maxsec.policy import PolicyEngine
    from maxsec.runner import SafeRunner

    runner = SafeRunner(PolicyEngine(config_for(tmp_path)))
    rep = host.audit_host(host.HostContext(runner, state_dir=str(tmp_path)))
    assert rep.checks
    assert not [c for c in rep.checks if c.status == CheckStatus.ERROR], [c.to_dict() for c in rep.checks]
