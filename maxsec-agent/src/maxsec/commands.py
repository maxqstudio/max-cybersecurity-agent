"""Fixed allowlist of executables the agent may run. No shell, no free-form arguments.

Only `{path}` placeholders are supported and they are validated by the policy engine.
"""

from __future__ import annotations

from maxsec.policy import CommandSpec

L, M, W = ("linux",), ("darwin",), ("win32",)
PS = ("-NoProfile", "-NonInteractive", "-Command")


def _ps(name: str, script: str, desc: str) -> CommandSpec:
    return CommandSpec(name, "powershell", (*PS, script), W, 45.0, desc)


_SPECS = [
    # Linux
    CommandSpec("linux.ufw_status", "ufw", ("status",), L, 15, "UFW firewall state (needs root)"),
    CommandSpec("linux.firewalld_state", "firewall-cmd", ("--state",), L, 15, "firewalld state"),
    CommandSpec("linux.lsblk_types", "lsblk", ("-rno", "TYPE"), L, 15, "block device types (crypt)"),
    # macOS
    CommandSpec(
        "darwin.alf_state", "/usr/libexec/ApplicationFirewall/socketfilterfw", ("--getglobalstate",), M, 15,
        "Application firewall",
    ),
    CommandSpec("darwin.filevault", "fdesetup", ("status",), M, 15, "FileVault status"),
    CommandSpec("darwin.gatekeeper", "spctl", ("--status",), M, 15, "Gatekeeper status"),
    CommandSpec("darwin.sip", "csrutil", ("status",), M, 15, "System Integrity Protection"),
    CommandSpec("darwin.lsof_listen", "lsof", ("-nP", "-iTCP", "-sTCP:LISTEN"), M, 30, "listening TCP sockets"),
    # Windows
    CommandSpec("win.firewall", "netsh", ("advfirewall", "show", "allprofiles", "state"), W, 30, "firewall profiles"),
    CommandSpec("win.netstat", "netstat", ("-ano", "-p", "TCP"), W, 30, "listening TCP sockets"),
    CommandSpec(
        "win.uac", "reg",
        ("query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "/v", "EnableLUA"), W, 15,
        "UAC enabled",
    ),
    _ps(
        "win.defender",
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
        "AntivirusSignatureAge | ConvertTo-Json -Compress",
        "Microsoft Defender status",
    ),
    _ps(
        "win.bitlocker",
        "Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object ProtectionStatus,VolumeStatus "
        "| ConvertTo-Json -Compress",
        "BitLocker status (needs admin)",
    ),
    _ps(
        "win.smb1",
        "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress",
        "SMBv1 server protocol",
    ),
    # Optional external scanners (read-only)
    CommandSpec(
        "osv.scan", "osv-scanner", ("scan", "source", "--format", "json", "-r", "{path}"),
        ("linux", "darwin", "win32"), 300, "OSV dependency vulnerability scan",
    ),
]

COMMANDS: dict[str, CommandSpec] = {s.name: s for s in _SPECS}

# Tools reported by `maxsec doctor` (presence only; nothing is executed).
KNOWN_TOOLS = (
    "wrangler", "firebase", "gcloud", "gh", "git",
    "gitleaks", "semgrep", "trivy", "osv-scanner", "syft",
    "ollama", "llama-server",
)
