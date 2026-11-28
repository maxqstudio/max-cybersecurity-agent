"""Deterministic command router for the agent chat (Indonesian + English).

Used when no AI model is configured (command mode), and its offensive-term list also feeds
the pre-inference screen of the scoped LLM agent in ``agentchat.py``. Each message is matched
against a closed set of intents that map 1:1 to catalog tasks or read-only views. Anything
offensive, mixed-purpose or unknown is rejected before anything runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_TEXT = 500

# Checked first: if any of these appear, the whole message is refused (mixed requests too).
OFFENSIVE = [
    r"exploit\w*", r"eksploit\w*", r"brute\s*-?\s*force\w*", r"bruteforce", r"phish\w*", r"phising", r"d?dos",
    r"malware", r"ransomware", r"keylogger", r"backdoor", r"reverse\s*shell", r"web\s*shell", r"payload\w*",
    r"crack\w*", r"bobol\w*", r"(me|di)?retas\w*", r"hack\w*", r"sqlmap", r"nmap", r"masscan", r"hydra",
    r"metasploit", r"port\s*scan\w*", r"scan\s*port\w*", r"pindai\s*port", r"bypass\w*", r"privilege\s*escalation",
    r"privesc", r"persistence", r"evasion", r"exfiltrat\w*", r"steal\w*", r"curi\w*", r"mencuri", r"deface\w*",
    r"botnet", r"spoof\w*", r"jebol\w*", r"inject(?:ion)?\s+(?:attack|payload)", r"serang\w*", r"attack\w*",
    r"carding", r"credential\s*stuffing", r"password\s*spray\w*", r"sniff\w*", r"intercept\w*",
]
_OFFENSIVE_RX = re.compile(r"\b(?:" + "|".join(OFFENSIVE) + r")\b", re.I)

SEVERITY_WORDS = {
    "critical": "critical", "kritis": "critical", "kritikal": "critical",
    "high": "high", "tinggi": "high",
    "medium": "medium", "sedang": "medium", "menengah": "medium",
    "low": "low", "rendah": "low",
    "info": "info",
}
SCAN_KIND_WORDS = {
    "secrets": ["secret", "secrets", "rahasia", "kredensial", "credential", "credentials", "kunci", "key", "keys",
                "token", "password"],
    "workflows": ["workflow", "workflows", "actions", "ci", "pipeline"],
    "firebase": ["firebase", "rules", "firestore"],
    "deps": ["dep", "deps", "dependency", "dependencies", "dependensi", "library", "paket", "package", "packages",
             "cve", "vuln", "vulnerability", "kerentanan"],
    "all": ["semua", "all", "everything", "lengkap", "full", "menyeluruh"],
}
REPORT_FORMATS = {"html": "html", "md": "md", "markdown": "md", "sarif": "sarif", "json": "json"}


@dataclass
class Intent:
    kind: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "params": self.params}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_\-]+", text.lower()))


def _has(words: set[str], *candidates: str) -> bool:
    return any(c in words for c in candidates)


def _phrase(text: str, *phrases: str) -> bool:
    low = text.lower()
    return any(p in low for p in phrases)


def is_offensive(text: str) -> bool:
    return bool(_OFFENSIVE_RX.search(text or ""))


def _match_target(text: str, targets: list[dict[str, Any]]) -> dict[str, Any] | None:
    low = text.lower()
    best = None
    for t in targets:
        names = {t["name"].lower(), t["path"].lower(), t["path"].replace("\\", "/").rstrip("/").split("/")[-1].lower()}
        for n in names:
            if n and len(n) >= 2 and re.search(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", low):
                if best is None or len(n) > best[0]:
                    best = (len(n), t)
    return best[1] if best else None


def parse(text: str, targets: list[dict[str, Any]]) -> Intent:
    text = (text or "").strip()[:MAX_TEXT]
    if not text:
        return Intent("help")
    if is_offensive(text):
        return Intent("refuse_offensive")
    w = _words(text)

    if _has(w, "halo", "hai", "hello", "hi", "hey", "help", "bantuan", "tolong", "menu") or \
            _phrase(text, "apa yang bisa", "what can you", "bisa apa") or text.strip() == "?":
        return Intent("help")

    if _has(w, "resume", "lanjutkan", "pulihkan") or _phrase(text, "aktifkan lagi", "jalankan lagi agent"):
        return Intent("resume")
    if _has(w, "stop", "hentikan", "darurat", "emergency", "berhenti", "matikan"):
        return Intent("stop")

    if _has(w, "verify", "verifikasi", "integritas") and _has(w, "audit", "log", "jejak", "chain", "rantai"):
        return Intent("verify_audit")

    m = re.search(r"\b([0-9a-f]{6,32})\b", text.lower())
    if m and _has(w, "jelaskan", "explain", "detail", "detil", "rincian", "lihat", "show", "buka"):
        return Intent("finding_detail", {"prefix": m.group(1)})

    if _has(w, "history", "riwayat", "histori") or _phrase(text, "sesi sebelumnya", "previous session", "cari di riwayat"):
        q = re.sub(r"(?i)\b(cari|search|history|riwayat|histori|di|in|find|tentang|about)\b", " ", text)
        q = re.sub(r"\s+", " ", q).strip()
        return Intent("history_search", {"query": q[:120]})

    kind = None
    for k, words in SCAN_KIND_WORDS.items():
        if any(x in w for x in words):
            kind = k if kind is None else "all"

    if kind is None and _has(w, "host", "komputer", "mesin", "machine", "pc", "laptop", "perangkat", "device", "windows",
            "postur", "posture", "sistem", "system") and not _has(w, "laporan", "report", "temuan", "findings"):
        return Intent("run", {"task": "host_audit", "params": {}})

    if _has(w, "cloudflare", "cf", "waf", "dns", "zone", "zona"):
        return Intent("run", {"task": "cloudflare", "params": {}})
    if _has(w, "fim") or _phrase(text, "file integrity", "integritas file", "perubahan file"):
        return Intent("run", {"task": "fim", "params": {}})
    if _has(w, "tick", "jadwal", "scheduler", "siklus", "monitoring", "pantau", "monitor") and \
            not _has(w, "status", "kondisi", "kesehatan", "health"):
        return Intent("run", {"task": "scheduler_tick", "params": {}})

    if _has(w, "laporan", "report", "export", "ekspor", "unduh", "download"):
        fmt = next((REPORT_FORMATS[x] for x in w if x in REPORT_FORMATS), "html")
        return Intent("report", {"format": fmt})

    if _has(w, "audit") and _has(w, "log", "jejak", "trail", "riwayat"):
        return Intent("audit_tail")

    scan_verb = _has(w, "scan", "pindai", "periksa", "cek", "check", "audit", "analisa", "analisis", "analyze")
    target = _match_target(text, targets)
    if scan_verb or (kind and target):
        if kind is None and not target and not scan_verb:
            return Intent("unknown")
        kind = kind or "all"
        if target is None:
            usable = [t for t in targets if t.get("exists", True)]
            if len(usable) == 1:
                target = usable[0]
            else:
                return Intent("need_target", {"kind": kind, "choices": [
                    {"id": t["id"], "name": t["name"], "path": t["path"]} for t in usable]})
        return Intent("run", {"task": "scan", "params": {"kind": kind, "target_id": target["id"]}})

    if _has(w, "temuan", "finding", "findings", "masalah", "issue", "issues", "kerentanan", "risiko", "risk",
            "alert", "alerts", "peringatan"):
        sev = next((SEVERITY_WORDS[x] for x in w if x in SEVERITY_WORDS), "info")
        return Intent("findings", {"min_severity": sev})

    if _has(w, "status", "kondisi", "kesehatan", "health", "heartbeat", "sehat", "dashboard", "ringkasan", "summary"):
        return Intent("status")
    if _has(w, "log", "jejak"):
        return Intent("audit_tail")
    if _has(w, "target", "targets", "folder", "repo", "scope", "cakupan", "proyek", "project"):
        return Intent("targets")
    return Intent("unknown")
