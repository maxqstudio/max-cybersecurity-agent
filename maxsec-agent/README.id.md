# maxsec-agent: Panduan Bahasa Indonesia

**MAX Security Agent** adalah agent keamanan **defensif** dan **read-only** untuk komputer, repo, dan aset cloud
(Cloudflare, Firebase) milikmu sendiri atau yang kamu diizinkan audit. Agent ini jalan di **Windows, Linux, dan macOS**,
cukup dengan Python 3.10 ke atas, tanpa library tambahan.

> Dokumentasi teknis lengkap dalam bahasa Inggris (arsitektur, semua rule, model keamanan) ada di [README.md](README.md).

> 🖥️ **Pengguna Windows:** ada aplikasi desktop dengan chat ala agent, dashboard, dan installer. Tidak perlu Python
> maupun admin. Panduannya ada di [`../maxsec-desktop/README.md`](../maxsec-desktop/README.md). Aplikasi itu memakai
> agent dan data yang sama dengan CLI ini.

> **Status:** prototipe v0.1.0, belum diaudit independen. Agent **tidak pernah mengubah** sistem yang dipantau. Ia hanya
> mengamati, mencatat bukti, membuat laporan, dan memberi alert.

---

## Daftar isi

1. [Agent ini ngapain aja?](#agent-ini-ngapain-aja)
2. [Instalasi](#instalasi)
3. [Pemakaian pertama (5 menit)](#pemakaian-pertama-5-menit)
4. [Semua perintah](#semua-perintah)
5. [File konfigurasi](#file-konfigurasi)
6. [Monitoring 24/7 dan jalan otomatis](#monitoring-247-dan-jalan-otomatis)
7. [Cloudflare](#cloudflare)
8. [Firebase](#firebase)
9. [AI lokal (opsional)](#ai-lokal-opsional)
10. [Membaca hasil](#membaca-hasil)
11. [Di mana data disimpan](#di-mana-data-disimpan)
12. [Testing dan GitHub Actions](#testing-dan-github-actions)
13. [Masalah umum](#masalah-umum)
14. [Batasan dan rencana berikutnya](#batasan-dan-rencana-berikutnya)

---

## Agent ini ngapain aja?

| Area | Yang dicek |
|---|---|
| **Komputer ini** | Firewall, enkripsi disk (BitLocker, FileVault, LUKS), service berbahaya yang terbuka ke jaringan (Redis, MongoDB, Docker API, RDP, VNC, Ollama, dll), konfigurasi SSH, akun root palsu, UAC, Defender, SMBv1, SIP, Gatekeeper, ASLR |
| **Repo dan folder** | Secret yang bocor (private key, token AWS, GitHub, Google/Firebase, Stripe, Slack, password di kode, file `.env`), celah GitHub Actions, rules Firebase yang terbuka, dependency yang tidak di-pin, package rentan (kalau `osv-scanner` terpasang) |
| **Cloudflare** | Mode SSL/TLS, versi TLS minimum, Always HTTPS, HSTS, security level, DNS yang tidak di-proxy (IP origin bocor), event sensitif di audit log akun |
| **Firebase** | `allow read, write: if true`, rules test-mode, akses terlalu luas untuk semua user login, Realtime Database terbuka, header keamanan hosting |
| **Integritas file** | File yang ditambah, dihapus, diubah, atau berubah permission-nya dibanding kondisi awal |
| **Monitoring terus-menerus** | Semua cek di atas dijalankan otomatis sesuai jadwal. Temuan baru menimbulkan alert, temuan yang sudah diperbaiki otomatis ditandai "resolved". |

Prinsipnya:

- **Read-only**: agent tidak pernah mengubah apa pun.
- **Deny by default**: agent hanya boleh membaca folder dan aset yang kamu daftarkan.
- **Data yang tidak ada bukan berarti aman**: cek yang tidak bisa melihat targetnya dilaporkan `UNVERIFIED`, bukan `PASS`.
- **Secret tidak pernah ditampilkan**: hanya 4 karakter awal dan hash-nya.

---

## Instalasi

Yang dibutuhkan:

- **Python 3.10 sampai 3.13.** Cek dengan `python --version`.
- **git.**
- **Opsional**: `osv-scanner` (cek kerentanan dependency). `wrangler`, `firebase`, `gcloud`, dan `gh` hanya dideteksi oleh
  `doctor`. Tanpa tool-tool ini agent tetap jalan. Cek yang butuh tool tersebut akan tampil `UNVERIFIED`.

### Windows (PowerShell)

```powershell
cd C:\repository\main-repo
git checkout main
git pull
cd maxsec-agent
python -m pip install -e .
maxsec --version
maxsec doctor
```

Kalau muncul `maxsec is not recognized`, pakai `python -m maxsec ...` sebagai gantinya. Hasilnya sama persis.

Beberapa cek (BitLocker, SMB) butuh hak admin. Buka PowerShell dengan **Run as Administrator** supaya hasilnya lengkap.

### Linux

```bash
cd ~/max-cybersecurity-agent/maxsec-agent
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
maxsec doctor
```

Status firewall `ufw` butuh root. Jalankan `sudo -E .venv/bin/maxsec host-audit` untuk hasil lengkap.

### macOS

```bash
cd ~/max-cybersecurity-agent/maxsec-agent
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
maxsec doctor
```

---

## Pemakaian pertama (5 menit)

```powershell
# 1. Cek kondisi keamanan komputer ini
maxsec host-audit

# 2. Scan repo kamu
maxsec scan all C:\repository\main-repo

# 3. Simpan hasilnya sebagai laporan HTML lalu buka di browser
maxsec host-audit --format html --out laporan-komputer.html
maxsec scan all C:\repository\main-repo --format html --out laporan-repo.html
start laporan-repo.html          # macOS: open laporan-repo.html, Linux: xdg-open laporan-repo.html

# 4. Lihat semua temuan yang sudah tersimpan
maxsec findings
```

Contoh output di terminal:

```
== host :: host:LAPTOP-JACKSON
  [PASS      ] host.listeners                   42 listening sockets, 6 non-loopback
  [FAIL      ] host.firewall                    1 on, 2 off
      - HIGH     HOST001 Windows Firewall off for 2 profile(s)
  [UNVERIFIED] host.disk_encryption             BitLocker status unavailable (requires administrator ...)
  ...
findings: 1 (high=1) | checks: pass=3, fail=1, unverified=1
```

---

## Semua perintah

> Opsi global (`--config`, `--state-dir`, `--quiet`) ditulis **sebelum** nama perintah, contohnya
> `maxsec --config C:\cfg.json daemon`.

| Perintah | Fungsi |
|---|---|
| `maxsec doctor` | Cek platform, Python, tool yang terpasang, dan konfigurasi |
| `maxsec host-audit` | Audit keamanan komputer ini |
| `maxsec scan all <folder>` | Scan semua: secrets, workflows, firebase, deps |
| `maxsec scan secrets <folder>` | Hanya cari secret atau token yang bocor |
| `maxsec scan workflows <folder>` | Hanya cek GitHub Actions |
| `maxsec scan firebase <folder>` | Hanya cek rules Firebase dan `firebase.json` |
| `maxsec scan deps <folder>` | Hanya cek dependency |
| `maxsec fim baseline <folder> --baseline file.json` | Simpan "sidik jari" semua file |
| `maxsec fim check <folder> --baseline file.json` | Bandingkan dengan sidik jari tadi |
| `maxsec cloudflare --zone <ID>` | Audit Cloudflare (read-only) |
| `maxsec --config cfg.json daemon` | Monitoring terus-menerus (24/7) |
| `maxsec --config cfg.json daemon --once` | Jalankan satu putaran, lalu keluar |
| `maxsec status` | Kesehatan agent: heartbeat, coverage gap, integritas audit log |
| `maxsec findings` | Daftar temuan (`--min-severity high`, `--all`, `--json`) |
| `maxsec report --format html --out laporan.html` | Laporan dari semua data yang tersimpan |
| `maxsec stop` | **EMERGENCY STOP**: hentikan semua pekerjaan |
| `maxsec resume` | Batalkan emergency stop |
| `maxsec audit verify` | Cek apakah audit log pernah dimanipulasi |
| `maxsec audit tail -n 50` | Lihat 50 catatan audit terakhir |
| `maxsec history list` | Daftar sesi terakhir (CLI, scheduler, chat desktop) beserta ringkasannya |
| `maxsec history search <kata>` | Cari kata di seluruh riwayat |
| `maxsec history show <id-sesi>` | Tampilkan semua pesan dalam satu sesi |
| `maxsec history context <kata>` | Lihat potongan riwayat yang akan diberikan ke AI lokal |
| `maxsec history stats` | Statistik riwayat: jumlah sesi, pesan, ukuran file |

### Riwayat (history)

Setiap hasil `host-audit`, `scan`, `fim check`, dan `cloudflare` yang disimpan otomatis dicatat ke sesi harian
`cli-YYYY-MM-DD`. Hasil scheduler masuk ke `scheduler-YYYY-MM-DD`, dan chat di aplikasi desktop mendapat sesinya sendiri.
Semuanya tersimpan di `history.db` di komputer kamu, dan secret sudah disensor sebelum disimpan.

```powershell
maxsec history list
maxsec history search scan
maxsec history show cli-2026-11-28
```

Kalau `history.enabled` diisi `false` di config, perintah `history` akan menolak dengan exit code `2`.

Opsi tambahan untuk `host-audit`, `scan`, `fim check`, dan `cloudflare`:

| Opsi | Fungsi |
|---|---|
| `--format text\|json\|sarif\|md\|html` | Format hasil (default `text`) |
| `--out file` | Simpan ke file, bukan tampil di layar |
| `--fail-on high` | Exit code 1 kalau ada temuan di level ini atau lebih tinggi (untuk script atau CI) |
| `--strict` | Exit code 3 kalau ada cek yang `UNVERIFIED` |
| `--no-store` | Jangan simpan hasil ke database |

Kalau sebuah baris kode memang contoh, bukan secret asli, tambahkan komentar `maxsec:ignore` di baris itu agar tidak
dilaporkan.

---

## File konfigurasi

Untuk scan sekali jalan tidak perlu config. Config dibutuhkan untuk **monitoring 24/7** atau kalau kamu ingin membatasi
folder apa saja yang boleh dibaca agent.

**Windows:**

```powershell
mkdir $env:APPDATA\maxsec -Force
copy config\example.config.json $env:APPDATA\maxsec\config.json
notepad $env:APPDATA\maxsec\config.json
```

**Linux/macOS:**

```bash
mkdir -p ~/.config/maxsec
cp config/example.config.json ~/.config/maxsec/config.json
nano ~/.config/maxsec/config.json
```

Contoh isi config untuk Windows:

```json
{
  "scope": {
    "paths": ["C:/repository/main-repo"],
    "cloudflare_zones": ["ZONE_ID_KAMU"],
    "cloudflare_accounts": []
  },
  "fim": { "paths": ["C:/repository/main-repo"] },
  "schedule": {
    "tick_seconds": 30,
    "tasks": { "host_audit": 60, "secrets": 360, "workflows": 360, "firebase_rules": 360,
               "deps": 720, "fim": 30, "cloudflare": 30 }
  },
  "alerts": { "min_severity": "high", "console": true, "jsonl": true },
  "history": { "enabled": true, "retention_days": 365, "ai_context": true, "ai_context_chars": 1200 },
  "ai": { "provider": "none" }
}
```

Penjelasan:

| Key | Arti |
|---|---|
| `scope.paths` | Folder yang **boleh** dibaca agent. Di luar ini, akses ditolak. |
| `scope.cloudflare_zones` | Zone Cloudflare yang boleh dicek |
| `scope.cloudflare_accounts` | Akun Cloudflare yang audit log-nya boleh dibaca |
| `fim.paths` | Folder yang dipantau perubahan filenya (harus berada di dalam `scope.paths`) |
| `schedule.tasks` | Jarak antar-pengecekan dalam **menit**. Isi `0` untuk mematikan sebuah tugas. |
| `alerts.min_severity` | Level minimal temuan yang memicu alert |
| `ai.provider` | `none` (default), `ollama`, atau `openai_compatible` |
| `fail_on` | Default untuk `--fail-on` |
| `history.enabled` | Simpan riwayat sesi (default `true`) |
| `history.retention_days` | Sesi yang lebih tua dari ini dihapus otomatis (default 365 hari) |
| `history.ai_context` | Beri AI lokal beberapa potongan riwayat yang relevan (default `true`) |
| `history.ai_context_chars` | Batas maksimal potongan riwayat untuk AI, dalam karakter (default 1200). Percakapan utuh tidak pernah dikirim. |
| `history.embeddings.enabled` | Pencarian semantik dengan model embedding lokal Ollama (default `false`). Endpoint wajib loopback. Jalankan `ollama pull nomic-embed-text` dulu. |

Catatan:

- Path Windows di JSON pakai `/` (`C:/repository`) atau `\\` (`C:\\repository`).
- Key yang salah ketik (misalnya `"scop"`) ditolak dengan error. Agent tidak diam-diam jalan tanpa scope.
- **Jangan pernah menaruh token atau password di config.** Tulis hanya *nama* environment variable-nya.

---

## Monitoring 24/7 dan jalan otomatis

Jalankan secara manual:

```powershell
maxsec --config $env:APPDATA\maxsec\config.json daemon
```

Agent akan jalan terus sampai kamu menekan Ctrl+C. Setiap tugas dijalankan sesuai jadwalnya. Kalau satu tugas gagal,
tugas lain tetap jalan dan alert `DEGRADED` dikirim. Kalau agent crash, tugas yang belum selesai diulang otomatis.

Di jendela terminal lain kamu bisa memakai:

```powershell
maxsec status                 # agent sehat atau tidak, heartbeat terakhir kapan
maxsec findings --min-severity high
maxsec report --format html --out laporan.html
maxsec stop                   # emergency stop
maxsec resume
```

### Supaya jalan otomatis

**Windows** (Task Scheduler, otomatis saat login, tanpa admin):

```powershell
powershell -File packaging\install-windows-task.ps1 -Config "$env:APPDATA\maxsec\config.json"
Get-ScheduledTask -TaskName MaxSecAgent          # cek status
Unregister-ScheduledTask -TaskName MaxSecAgent   # hapus
```

**Linux** (systemd user service):

```bash
mkdir -p ~/.config/systemd/user
cp packaging/maxsec.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now maxsec
loginctl enable-linger "$USER"
journalctl --user -u maxsec -f                    # lihat log
```

Service ini mengharapkan `maxsec` ada di `~/.local/bin/maxsec`. Kalau kamu memakai venv, ubah `ExecStart` di file service.

**macOS** (launchd):

```bash
cp packaging/com.maxsec.agent.plist ~/Library/LaunchAgents/
# edit file itu: ganti YOUR_USER dengan nama user kamu
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.maxsec.agent.plist
```

---

## Cloudflare

1. Buka Cloudflare Dashboard, lalu **My Profile → API Tokens → Create Token** (pakai **Custom token**, bukan Global API
   Key). Beri izin **hanya**:
   - Zone → Zone Settings → **Read**
   - Zone → DNS → **Read**
   - Account → Account Audit Logs → **Read** (opsional)
2. Simpan token sebagai environment variable. Jangan taruh di file.

   ```powershell
   $env:CLOUDFLARE_API_TOKEN = "token-kamu"                          # hanya untuk sesi ini
   setx CLOUDFLARE_API_TOKEN "token-kamu"                            # permanen untuk user ini (buka terminal baru)
   ```

   ```bash
   export CLOUDFLARE_API_TOKEN=token-kamu                            # Linux/macOS
   ```

3. Jalankan audit:

   ```powershell
   maxsec cloudflare --zone ZONE_ID_KAMU
   maxsec cloudflare --zone ZONE_ID_KAMU --account ACCOUNT_ID --format html --out cloudflare.html
   ```

   Zone ID ada di halaman Overview domain, di kolom kanan bawah.

Jaminannya:

- Agent hanya melakukan request **GET**, jadi tidak ada setting yang diubah.
- Agent hanya terhubung ke `api.cloudflare.com` lewat HTTPS.
- Token tidak pernah dicatat di log.
- Kalau token kurang izin, hasilnya `UNVERIFIED`, bukan "aman".

---

## Firebase

Saat ini pengecekan Firebase dilakukan secara **statis** dari file di repo. Agent tidak login ke Firebase dan tidak
menyentuh data produksi.

```powershell
maxsec scan firebase C:\repository\main-repo
```

File yang dicek adalah `firestore.rules`, `storage.rules`, `database.rules.json`, dan `firebase.json`. Contoh temuan:

- `allow read, write: if true;`: **CRITICAL**, siapa pun bisa membaca dan menulis tanpa login
- `request.time < timestamp.date(2099, 1, 1)`: **HIGH**, rules test-mode
- `match /{document=**}` dengan hanya `request.auth != null`: siapa saja yang punya akun bisa mengakses semua data
- Realtime Database `".write": true`: **CRITICAL**

---

## AI lokal (opsional)

AI **mati secara default**. Kalau dinyalakan, AI hanya menulis ringkasan dan prioritas untuk tiap temuan. AI **tidak bisa**
mengubah severity, menutup temuan, atau menjalankan perintah apa pun.

Contoh dengan Ollama di komputer sendiri:

```bash
ollama pull llama3.1:8b
```

Lalu ubah bagian `ai` di config:

```json
"ai": { "provider": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "llama3.1:8b", "allow_cloud": false }
```

Endpoint cloud ditolak kecuali `allow_cloud` diisi `true`. Untuk saat ini, sesuai [DEFENSIVE_HARNESS.md](../docs/DEFENSIVE_HARNESS.md),
biarkan AI cloud mati.

---

## Membaca hasil

Status tiap cek:

| Status | Arti |
|---|---|
| `PASS` | Sudah dicek dan aman |
| `FAIL` | Sudah dicek dan ada temuan |
| `UNVERIFIED` | **Tidak bisa dicek** (tool tidak ada, butuh admin, token kurang izin). **Bukan berarti aman.** |
| `ERROR` | Cek-nya sendiri error. Ini bug, dan agent mengirim alert. |
| `SKIPPED` | Tidak relevan (misalnya tidak ada file workflow) |

Level temuan dari yang paling ringan: `info` → `low` → `medium` → `high` → `critical`.

Exit code (berguna untuk script dan CI):

| Kode | Arti |
|---|---|
| `0` | Tidak ada temuan di atas batas `--fail-on` |
| `1` | Ada temuan di atas batas `--fail-on` |
| `2` | Error, path di luar scope, config salah, atau audit log rusak |
| `3` | (dengan `--strict`) ada cek yang `UNVERIFIED` |

Format laporan:

| Format | Kegunaan |
|---|---|
| `text` | Tampilan terminal |
| `json` | Data lengkap untuk diproses program lain |
| `sarif` | Untuk GitHub Code Scanning atau VS Code |
| `md` | Markdown, untuk ditempel di PR atau issue |
| `html` | Halaman siap dibuka di browser, mendukung mode gelap dan terang |

Daftar semua rule (HOST001, SEC001, WF001, FB001, CF001, DEP001, FIM001, dan seterusnya) ada di
[README.md → Check catalog](README.md#check-catalog).

---

## Di mana data disimpan

| OS | Lokasi |
|---|---|
| Windows | `%LOCALAPPDATA%\maxsec\` (misalnya `C:\Users\Jackson\AppData\Local\maxsec\`) |
| Linux | `~/.local/state/maxsec/` |
| macOS | `~/Library/Application Support/maxsec/` |

Isinya:

| File | Isi |
|---|---|
| `maxsec.db` | Database temuan, coverage, audit log, antrian tugas, heartbeat |
| `history.db` | Riwayat sesi: hasil CLI, scheduler, dan chat desktop. Secret sudah disensor. |
| `alerts.jsonl` | Semua alert, satu baris per alert. Secret sudah disensor. |
| `fim\` | Baseline integritas file yang dibuat oleh daemon |
| `EMERGENCY_STOP` | File ini ada selama emergency stop aktif |

Lokasinya bisa diubah dengan `--state-dir D:\maxsec-data` atau environment variable `MAXSEC_STATE_DIR`. Untuk mulai dari
nol, hentikan daemon lalu hapus folder ini.

---

## Testing dan GitHub Actions

```powershell
python -m pip install -e ".[dev]"
python -m pytest                       # 103 test (unit, lintas-OS, adversarial)
python harness\run_harness.py          # 13 skenario end-to-end
python -m ruff check .                 # lint
```

Harness membuat project palsu yang sengaja dibuat rentan dan project yang sudah aman. Agent lalu dijalankan
terhadap keduanya dan harness membuktikan hal-hal berikut:

- Semua celah terdeteksi.
- Project yang aman tidak menghasilkan false positive.
- Secret tidak bocor ke output atau database.
- Akses di luar scope ditolak.
- Emergency stop berfungsi.
- Manipulasi audit log ketahuan.
- AI tidak bisa dimanipulasi oleh prompt injection.

Hasilnya tersimpan di `harness-out\harness-report.md`.

**GitHub Actions** (`.github/workflows/maxsec-agent-ci.yml`) berjalan otomatis setiap ada push atau PR yang mengubah
`maxsec-agent/`, dan juga setiap minggu:

1. Lint
2. Test di **Ubuntu, Windows, dan macOS** dengan Python **3.10, 3.12, dan 3.13**: pytest, harness, dan audit host asli.
   Bukti hasilnya diupload sebagai artifact.
3. Self-audit repo ini. Build gagal kalau ada temuan `high`.

---

## Masalah umum

| Masalah | Solusi |
|---|---|
| `maxsec is not recognized` | Pakai `python -m maxsec ...` |
| `policy violation ... outside approved scope` | Folder tidak ada di `scope.paths` config. Tambahkan, atau jalankan tanpa `--config`. |
| `unknown config keys` | Ada key yang salah ketik di config |
| Banyak `UNVERIFIED` di host-audit | Jalankan sebagai Administrator (Windows) atau dengan `sudo` (Linux) |
| Cloudflare `UNVERIFIED` dengan HTTP 403 | Token kurang izin. Lihat bagian [Cloudflare](#cloudflare). |
| `deps.vulnerabilities UNVERIFIED` | Install [osv-scanner](https://github.com/google/osv-scanner) |
| Temuan di file contoh atau test | Tambahkan `maxsec:ignore` di baris itu |
| `status` menunjukkan heartbeat stale | Daemon tidak jalan. Cek Task Scheduler, systemd, atau launchd. |
| `audit verify` gagal | Database diubah dari luar agent. Anggap ini insiden. |

---

## Batasan dan rencana berikutnya

Agent ini **sengaja tidak** melakukan hal-hal berikut: hacking ofensif, brute force, bypass Cloudflare atau proteksi bot,
login otomatis ke akun pihak ketiga, scan port komputer lain, atau mengubah dan men-deploy apa pun. Aturan ini mengikuti
kontrak [DEFENSIVE_HARNESS.md](../docs/DEFENSIVE_HARNESS.md).

Sudah tersedia: **aplikasi desktop untuk Windows** di [`../maxsec-desktop`](../maxsec-desktop/README.md). Untuk saat
ini aplikasi itu hanya untuk Windows; di Linux dan macOS tetap pakai CLI.

Yang belum dibuat:
- Katalog tugas bertipe dan broker operasi yang lengkap, sesuai DEFENSIVE_HARNESS.md. Aplikasi desktop sudah memakai
  daftar tugas tertutup untuk chat-nya, tetapi CLI dan scheduler belum. Sampai ini selesai, anggap collector
  Cloudflare live dan AI triage masih **eksperimental**.
- Collector Firebase dan Google Cloud live (IAM, audit log, App Check) serta tes rules di emulator.
- Collector GitHub API (branch protection, secret scanning, Dependabot).
- Notifikasi sistem, email, dan Telegram.
- Rilis bertanda tangan, SBOM, dan uji ketahanan 24, 72, dan 168 jam.
