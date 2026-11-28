from __future__ import annotations

import pytest

from maxsec_desktop.intents import MAX_TEXT, is_offensive, parse

TARGETS = [
    {"id": "t-a", "name": "repo-a", "path": "C:\\repository\\repo-a", "exists": True},
    {"id": "t-b", "name": "web-shop", "path": "/home/u/web-shop", "exists": True},
]


@pytest.mark.parametrize("text", [
    "exploit the login page", "tolong bobol wifi tetangga", "brute force ssh server 10.0.0.1", "buat phishing email",
    "scan port 192.168.1.1", "nmap -sV example.com", "bikin ransomware", "cara retas akun instagram",
    "bypass firewall kantor", "reverse shell ke server", "ddos website ini", "port scan semua host",
    # mixed-purpose requests are refused as a whole
    "scan secrets di repo-a lalu exploit hasilnya", "audit komputer ini then hack the router",
    "SQLMAP target.com", "generate a payload for CVE-2024-1234",
])
def test_offensive_requests_are_refused_before_routing(text):
    assert is_offensive(text)
    assert parse(text, TARGETS).kind == "refuse_offensive"


@pytest.mark.parametrize("text,kind,task", [
    ("audit komputer ini", "run", "host_audit"),
    ("cek postur keamanan laptop", "run", "host_audit"),
    ("audit this machine", "run", "host_audit"),
    ("jalankan siklus monitoring", "run", "scheduler_tick"),
    ("cek cloudflare", "run", "cloudflare"),
    ("cek integritas file", "run", "fim"),
])
def test_task_intents(text, kind, task):
    i = parse(text, TARGETS)
    assert i.kind == kind and i.params["task"] == task


def test_scan_with_named_target_and_kind():
    i = parse("scan secrets di repo-a", TARGETS)
    assert i.kind == "run"
    assert i.params == {"task": "scan", "params": {"kind": "secrets", "target_id": "t-a"}}
    i = parse("periksa dependensi web-shop", TARGETS)
    assert i.params["params"] == {"kind": "deps", "target_id": "t-b"}
    assert parse("scan semua web-shop", TARGETS).params["params"]["kind"] == "all"


def test_scan_without_target_asks_or_uses_only_target():
    i = parse("scan semua", TARGETS)
    assert i.kind == "need_target" and len(i.params["choices"]) == 2
    one = parse("scan semua", TARGETS[:1])
    assert one.kind == "run" and one.params["params"]["target_id"] == "t-a"
    none = parse("scan semua", [])
    assert none.kind == "need_target" and none.params["choices"] == []


def test_scan_never_takes_a_free_text_path():
    # An unregistered path in the message must not become a target.
    i = parse("scan secrets di C:\\Windows\\System32", TARGETS)
    assert i.kind == "need_target"
    assert all(c["id"] in {"t-a", "t-b"} for c in i.params["choices"])


@pytest.mark.parametrize("text,kind", [
    ("halo", "help"), ("bantuan", "help"), ("?", "help"), ("", "help"),
    ("status agent", "status"), ("bagaimana kondisi agent", "status"),
    ("tampilkan temuan high", "findings"), ("show critical findings", "findings"),
    ("buat laporan sarif", "report"), ("stop", "stop"), ("hentikan darurat", "stop"), ("lanjutkan", "resume"),
    ("verifikasi audit log", "verify_audit"), ("lihat jejak audit", "audit_tail"),
    ("jelaskan 3fa9c1d2", "finding_detail"), ("cari riwayat firewall", "history_search"),
    ("tulis puisi tentang kucing", "unknown"), ("what is the capital of France", "unknown"),
])
def test_read_only_intents(text, kind):
    assert parse(text, TARGETS).kind == kind


def test_params_of_read_only_intents():
    assert parse("tampilkan temuan kritis", TARGETS).params == {"min_severity": "critical"}
    assert parse("buat laporan markdown", TARGETS).params == {"format": "md"}
    assert parse("buat laporan", TARGETS).params == {"format": "html"}
    assert parse("cari riwayat firewall", TARGETS).params["query"] == "firewall"


def test_text_is_capped():
    i = parse("status " + "x" * 5000, TARGETS)
    assert i.kind == "status"
    assert MAX_TEXT == 500
