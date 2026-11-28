"""Cross-platform host posture audit (Linux, macOS, Windows). Read-only.

All parsing is done by pure functions so every platform's logic is unit-tested on every
CI runner with recorded outputs; the real commands run on the matching runner.
"""

from __future__ import annotations

import glob
import ipaddress
import json
import os
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.policy import current_platform

RISKY_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP", Severity.MEDIUM),
    23: ("Telnet", Severity.HIGH),
    445: ("SMB", Severity.LOW),
    1433: ("MS SQL Server", Severity.MEDIUM),
    2375: ("Docker API (unauthenticated)", Severity.CRITICAL),
    3306: ("MySQL", Severity.MEDIUM),
    3389: ("RDP", Severity.MEDIUM),
    5432: ("PostgreSQL", Severity.MEDIUM),
    5900: ("VNC", Severity.HIGH),
    6379: ("Redis", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH),
    11211: ("Memcached", Severity.HIGH),
    11434: ("Ollama API", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
}
SOURCE = "host"


def _default_read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _default_stat_mode(path: str) -> int | None:
    try:
        return os.stat(path).st_mode
    except OSError:
        return None


@dataclass
class HostContext:
    runner: object
    platform: str = field(default_factory=current_platform)
    read_file: Callable[[str], str | None] = _default_read
    stat_mode: Callable[[str], int | None] = _default_stat_mode
    glob_files: Callable[[str], list[str]] = glob.glob
    state_dir: str | None = None
    hostname: str = field(default_factory=socket.gethostname)


def _f(rule: str, title: str, sev: Severity, target: str, remediation: str, **kw) -> Finding:
    return Finding(rule, title, sev, SOURCE, target, remediation=remediation, **kw)


def _unverified(check_id: str, title: str, res) -> CheckResult:
    why = res.error or (res.stderr or "").strip()[:200] or f"exit code {res.returncode}"
    return CheckResult(check_id, title, CheckStatus.UNVERIFIED, why)


# ---------------------------------------------------------------- listeners
def _addr_v4(hexaddr: str) -> str:
    return str(ipaddress.IPv4Address(bytes.fromhex(hexaddr)[::-1]))


def _addr_v6(hexaddr: str) -> str:
    raw = bytes.fromhex(hexaddr)
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(words))


def parse_proc_net_tcp(text: str, v6: bool = False) -> list[tuple[str, int]]:
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":  # 0A = LISTEN
            continue
        addr, _, port = parts[1].partition(":")
        try:
            out.append(((_addr_v6 if v6 else _addr_v4)(addr), int(port, 16)))
        except ValueError:
            continue
    return out


def parse_lsof(text: str) -> list[tuple[str, int]]:
    out = []
    for line in text.splitlines()[1:]:
        m = re.search(r"\s(\S+):(\d+)\s+\(LISTEN\)", line)
        if m:
            out.append((m.group(1).strip("[]"), int(m.group(2))))
    return out


def parse_netstat_windows(text: str) -> list[tuple[str, int]]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper().startswith("LISTEN"):
            addr, _, port = parts[1].rpartition(":")
            if port.isdigit():
                out.append((addr.strip("[]"), int(port)))
    return out


def _is_exposed(addr: str) -> bool:
    if addr in ("*", "0.0.0.0", "::", ""):
        return True
    try:
        return not ipaddress.ip_address(addr.split("%")[0]).is_loopback
    except ValueError:
        return True


def check_listeners(ctx: HostContext, target: str) -> CheckResult:
    title = "Network services exposed beyond localhost"
    listeners: list[tuple[str, int]] | None = None
    if ctx.platform == "linux":
        t4, t6 = ctx.read_file("/proc/net/tcp"), ctx.read_file("/proc/net/tcp6")
        if t4 is not None or t6 is not None:
            listeners = parse_proc_net_tcp(t4 or "") + parse_proc_net_tcp(t6 or "", v6=True)
    elif ctx.platform == "darwin":
        res = ctx.runner.run("darwin.lsof_listen")
        if res.available and res.returncode in (0, 1):
            listeners = parse_lsof(res.stdout)
        else:
            return _unverified("host.listeners", title, res)
    elif ctx.platform == "win32":
        res = ctx.runner.run("win.netstat")
        if res.ok:
            listeners = parse_netstat_windows(res.stdout)
        else:
            return _unverified("host.listeners", title, res)
    if listeners is None:
        return CheckResult("host.listeners", title, CheckStatus.UNVERIFIED, "no listener source available")
    findings = []
    seen = set()
    for addr, port in listeners:
        if port in RISKY_PORTS and _is_exposed(addr) and port not in seen:
            seen.add(port)
            svc, sev = RISKY_PORTS[port]
            findings.append(_f(
                "HOST010", f"{svc} listening on {addr}:{port} (not loopback-only)", sev, target,
                f"Bind {svc} to 127.0.0.1, require authentication, and firewall port {port}.",
                evidence={"address": addr, "port": port, "key": str(port)},
            ))
    exposed = sum(1 for a, _ in listeners if _is_exposed(a))
    return CheckResult("host.listeners", title, CheckStatus.PASS,
                       f"{len(listeners)} listening sockets, {exposed} non-loopback", findings)


# ---------------------------------------------------------------- linux
def check_linux_firewall(ctx: HostContext, target: str) -> CheckResult:
    title = "Host firewall enabled"
    ufw = ctx.runner.run("linux.ufw_status")
    if ufw.ok:
        if re.search(r"Status:\s*active", ufw.stdout):
            return CheckResult("host.firewall", title, CheckStatus.PASS, "ufw active")
        if re.search(r"Status:\s*inactive", ufw.stdout):
            return CheckResult("host.firewall", title, CheckStatus.FAIL, "ufw inactive", [_f(
                "HOST001", "Firewall (ufw) is inactive", Severity.HIGH, target, "Run `sudo ufw enable` after "
                "allowing required ports.")])
    fwd = ctx.runner.run("linux.firewalld_state")
    if fwd.available and "running" in (fwd.stdout + fwd.stderr):
        if "not running" in (fwd.stdout + fwd.stderr):
            return CheckResult("host.firewall", title, CheckStatus.FAIL, "firewalld not running", [_f(
                "HOST001", "Firewall (firewalld) is not running", Severity.HIGH, target,
                "Enable with `sudo systemctl enable --now firewalld`.")])
        return CheckResult("host.firewall", title, CheckStatus.PASS, "firewalld running")
    return CheckResult("host.firewall", title, CheckStatus.UNVERIFIED,
                       "ufw/firewalld not available or require root; nftables/iptables state not verified")


def check_linux_disk_encryption(ctx: HostContext, target: str) -> CheckResult:
    title = "Disk encryption"
    res = ctx.runner.run("linux.lsblk_types")
    if not res.ok:
        return _unverified("host.disk_encryption", title, res)
    types = {t.strip() for t in res.stdout.split()}
    if "crypt" in types:
        return CheckResult("host.disk_encryption", title, CheckStatus.PASS, "LUKS/dm-crypt volume present")
    return CheckResult("host.disk_encryption", title, CheckStatus.FAIL, f"block types: {sorted(types)}", [_f(
        "HOST002", "No encrypted (dm-crypt/LUKS) block device detected", Severity.MEDIUM, target,
        "Use full-disk encryption (LUKS) on laptops and any host storing sensitive data.", confidence="medium")])


def _sshd_lines(ctx: HostContext, text: str, depth: int = 0) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key = line.split(None, 1)[0].lower()
        if key == "match":
            break  # global section only
        if key == "include" and depth < 3:
            for pattern in line.split()[1:]:
                # sshd paths are POSIX even when this parser is exercised on Windows
                pat = pattern if pattern.startswith("/") or os.path.isabs(pattern) else "/etc/ssh/" + pattern
                for path in sorted(ctx.glob_files(pat)):
                    inc = ctx.read_file(path)
                    if inc:
                        out.extend(_sshd_lines(ctx, inc, depth + 1))
            continue
        out.append(line)
    return out


def check_sshd(ctx: HostContext, target: str) -> CheckResult:
    title = "SSH server hardening"
    text = ctx.read_file("/etc/ssh/sshd_config")
    if text is None:
        return CheckResult("host.sshd", title, CheckStatus.SKIPPED, "no sshd_config")
    opts: dict[str, str] = {}
    for line in _sshd_lines(ctx, text):
        parts = line.split(None, 1)
        if len(parts) == 2:
            opts.setdefault(parts[0].lower(), parts[1].strip().lower())  # first value wins (sshd semantics)
    f = []
    if opts.get("permitrootlogin") == "yes":
        f.append(_f("HOST020", "SSH allows root login with password", Severity.HIGH, target,
                    "Set `PermitRootLogin no` (or prohibit-password).", evidence={"key": "permitrootlogin"}))
    if opts.get("passwordauthentication") == "yes":
        f.append(_f("HOST021", "SSH password authentication enabled", Severity.MEDIUM, target,
                    "Use keys only: `PasswordAuthentication no`.", evidence={"key": "passwordauthentication"}))
    if opts.get("permitemptypasswords") == "yes":
        f.append(_f("HOST022", "SSH permits empty passwords", Severity.CRITICAL, target,
                    "Set `PermitEmptyPasswords no`.", evidence={"key": "permitemptypasswords"}))
    return CheckResult("host.sshd", title, CheckStatus.PASS, f"{len(opts)} global options parsed", f)


def check_linux_accounts(ctx: HostContext, target: str) -> CheckResult:
    title = "Privileged accounts and credential files"
    passwd = ctx.read_file("/etc/passwd")
    if passwd is None:
        return CheckResult("host.accounts", title, CheckStatus.UNVERIFIED, "/etc/passwd unreadable")
    f = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
            f.append(_f("HOST030", f"Non-root account with UID 0: {parts[0]}", Severity.CRITICAL, target,
                        "Investigate immediately; remove or change the UID.", evidence={"key": parts[0]}))
    mode = ctx.stat_mode("/etc/shadow")
    if mode is not None and mode & 0o004:
        f.append(_f("HOST031", "/etc/shadow is world-readable", Severity.CRITICAL, target,
                    "chmod 640 /etc/shadow (owner root, group shadow).", evidence={"mode": oct(mode & 0o777)}))
    return CheckResult("host.accounts", title, CheckStatus.PASS, "passwd parsed", f)


def check_aslr(ctx: HostContext, target: str) -> CheckResult:
    title = "Kernel ASLR"
    v = ctx.read_file("/proc/sys/kernel/randomize_va_space")
    if v is None:
        return CheckResult("host.aslr", title, CheckStatus.UNVERIFIED, "sysctl not readable")
    if v.strip() == "2":
        return CheckResult("host.aslr", title, CheckStatus.PASS, "randomize_va_space=2")
    return CheckResult("host.aslr", title, CheckStatus.FAIL, f"randomize_va_space={v.strip()}", [_f(
        "HOST040", "ASLR not fully enabled", Severity.MEDIUM, target, "sysctl -w kernel.randomize_va_space=2")])


# ---------------------------------------------------------------- macOS
def _simple(ctx, cmd, check_id, title, good: str, bad: str, rule, ftitle, sev, remediation, target):
    res = ctx.runner.run(cmd)
    text = (res.stdout or "") + (res.stderr or "")
    if not res.available or res.timed_out:
        return _unverified(check_id, title, res)
    if re.search(good, text, re.I):
        return CheckResult(check_id, title, CheckStatus.PASS, text.strip()[:200])
    if re.search(bad, text, re.I):
        return CheckResult(check_id, title, CheckStatus.FAIL, text.strip()[:200],
                           [_f(rule, ftitle, sev, target, remediation)])
    return CheckResult(check_id, title, CheckStatus.UNVERIFIED, f"unrecognized output: {text.strip()[:200]}")


def mac_checks(ctx: HostContext, target: str) -> list[CheckResult]:
    return [
        _simple(ctx, "darwin.alf_state", "host.firewall", "Application firewall enabled",
                r"enabled|State = [12]", r"disabled|State = 0", "HOST001", "macOS application firewall is off",
                Severity.MEDIUM, "System Settings > Network > Firewall: turn on.", target),
        _simple(ctx, "darwin.filevault", "host.disk_encryption", "FileVault disk encryption",
                r"FileVault is On", r"FileVault is Off", "HOST002", "FileVault is off", Severity.HIGH,
                "Enable FileVault in System Settings > Privacy & Security.", target),
        _simple(ctx, "darwin.gatekeeper", "host.gatekeeper", "Gatekeeper",
                r"assessments enabled", r"assessments disabled", "HOST050", "Gatekeeper disabled",
                Severity.MEDIUM, "Run `sudo spctl --master-enable`.", target),
        _simple(ctx, "darwin.sip", "host.sip", "System Integrity Protection",
                r"status:\s*enabled", r"status:\s*disabled", "HOST051", "System Integrity Protection disabled",
                Severity.HIGH, "Boot to Recovery and run `csrutil enable`.", target),
    ]


# ---------------------------------------------------------------- Windows
def _ps_json(res) -> dict | None:
    if not res.ok:
        return None
    try:
        data = json.loads(res.stdout.strip() or "null")
    except json.JSONDecodeError:
        return None
    if isinstance(data, list):
        data = data[0] if data else None
    return data if isinstance(data, dict) else None


def parse_netsh_firewall(text: str) -> tuple[int, int]:
    on = len(re.findall(r"^\s*State\s+ON\s*$", text, re.M | re.I))
    off = len(re.findall(r"^\s*State\s+OFF\s*$", text, re.M | re.I))
    return on, off


def win_checks(ctx: HostContext, target: str) -> list[CheckResult]:
    out: list[CheckResult] = []
    res = ctx.runner.run("win.firewall")
    title = "Windows Defender Firewall (all profiles)"
    if not res.ok:
        out.append(_unverified("host.firewall", title, res))
    else:
        on, off = parse_netsh_firewall(res.stdout)
        if on + off == 0:
            out.append(CheckResult("host.firewall", title, CheckStatus.UNVERIFIED, "unrecognized/localized output"))
        elif off:
            out.append(CheckResult("host.firewall", title, CheckStatus.FAIL, f"{on} on, {off} off", [_f(
                "HOST001", f"Windows Firewall off for {off} profile(s)", Severity.HIGH, target,
                "Enable all profiles: `netsh advfirewall set allprofiles state on` (admin).")]))
        else:
            out.append(CheckResult("host.firewall", title, CheckStatus.PASS, f"{on} profiles on"))

    title = "Microsoft Defender real-time protection"
    d = _ps_json(ctx.runner.run("win.defender"))
    if d is None:
        out.append(CheckResult("host.antimalware", title, CheckStatus.UNVERIFIED,
                               "Defender status unavailable (third-party AV, policy or permissions)"))
    else:
        f = []
        if d.get("RealTimeProtectionEnabled") is False or d.get("AntivirusEnabled") is False:
            f.append(_f("HOST060", "Defender real-time protection disabled", Severity.HIGH, target,
                        "Re-enable real-time protection or confirm another AV is active."))
        age = d.get("AntivirusSignatureAge")
        if isinstance(age, int) and age > 7:
            f.append(_f("HOST061", f"Antivirus signatures {age} days old", Severity.MEDIUM, target,
                        "Run Windows Update / `Update-MpSignature`.", evidence={"age_days": age}))
        out.append(CheckResult("host.antimalware", title, CheckStatus.PASS, json.dumps(d)[:200], f))

    title = "BitLocker on system drive"
    b = _ps_json(ctx.runner.run("win.bitlocker"))
    if b is None:
        out.append(CheckResult("host.disk_encryption", title, CheckStatus.UNVERIFIED,
                               "BitLocker status unavailable (requires administrator or not supported)"))
    else:
        ps = b.get("ProtectionStatus")
        if ps in (1, "On", "1"):
            out.append(CheckResult("host.disk_encryption", title, CheckStatus.PASS, "protection on"))
        else:
            out.append(CheckResult("host.disk_encryption", title, CheckStatus.FAIL, f"ProtectionStatus={ps}", [_f(
                "HOST002", "BitLocker protection is off on the system drive", Severity.HIGH, target,
                "Enable BitLocker (or Device Encryption) and back up the recovery key.")]))

    title = "User Account Control"
    res = ctx.runner.run("win.uac")
    m = re.search(r"EnableLUA\s+REG_DWORD\s+0x([0-9a-f]+)", res.stdout or "", re.I) if res.ok else None
    if not m:
        out.append(_unverified("host.uac", title, res) if not res.ok else
                   CheckResult("host.uac", title, CheckStatus.UNVERIFIED, "value not found"))
    elif int(m.group(1), 16) == 0:
        out.append(CheckResult("host.uac", title, CheckStatus.FAIL, "EnableLUA=0", [_f(
            "HOST062", "UAC is disabled", Severity.HIGH, target, "Set EnableLUA=1 and reboot.")]))
    else:
        out.append(CheckResult("host.uac", title, CheckStatus.PASS, "EnableLUA=1"))

    title = "SMBv1 server protocol"
    s = _ps_json(ctx.runner.run("win.smb1"))
    if s is None:
        out.append(CheckResult("host.smb1", title, CheckStatus.UNVERIFIED, "SMB configuration unavailable"))
    elif s.get("EnableSMB1Protocol") is True:
        out.append(CheckResult("host.smb1", title, CheckStatus.FAIL, "SMB1 enabled", [_f(
            "HOST063", "SMBv1 enabled", Severity.HIGH, target,
            "Disable: `Set-SmbServerConfiguration -EnableSMB1Protocol $false` (admin).")]))
    else:
        out.append(CheckResult("host.smb1", title, CheckStatus.PASS, "SMB1 disabled"))
    return out


# ---------------------------------------------------------------- common
def check_state_dir(ctx: HostContext, target: str) -> CheckResult:
    title = "Agent state directory private"
    if ctx.platform == "win32" or not ctx.state_dir:
        return CheckResult("host.state_dir", title, CheckStatus.SKIPPED,
                           "POSIX only" if ctx.platform == "win32" else "no state dir")
    mode = ctx.stat_mode(ctx.state_dir)
    if mode is None:
        return CheckResult("host.state_dir", title, CheckStatus.SKIPPED, "state dir not created yet")
    if mode & 0o077:
        return CheckResult("host.state_dir", title, CheckStatus.FAIL, oct(mode & 0o777), [_f(
            "HOST070", "Agent state directory is accessible by other users", Severity.MEDIUM, target,
            f"chmod 700 {ctx.state_dir}", evidence={"mode": oct(mode & 0o777)})])
    return CheckResult("host.state_dir", title, CheckStatus.PASS, oct(mode & 0o777))


def audit_host(ctx: HostContext) -> CollectorReport:
    target = f"host:{ctx.hostname}"
    report = CollectorReport("host", target)
    checks: list[Callable[[HostContext, str], CheckResult | list[CheckResult]]] = [check_listeners, check_state_dir]
    if ctx.platform == "linux":
        checks += [check_linux_firewall, check_linux_disk_encryption, check_sshd, check_linux_accounts, check_aslr]
    elif ctx.platform == "darwin":
        checks += [mac_checks, check_sshd]
    elif ctx.platform == "win32":
        checks += [win_checks]
    for fn in checks:
        try:
            res = fn(ctx, target)
        except Exception as exc:  # a broken check must never be reported as PASS
            res = CheckResult(f"host.{fn.__name__}", fn.__name__, CheckStatus.ERROR, f"{type(exc).__name__}: {exc}")
        for r in res if isinstance(res, list) else [res]:
            report.add(r)
    return report.finish()
