# maxsec-agent

Local-first, **read-only**, defensive security agent for assets you own or are authorized to audit.
Runs on **Windows, Linux and macOS** (Python 3.10+), with **zero third-party runtime dependencies**.

> Status: M01–M06 prototype on top of the M00 planning baseline (see `../docs`). Not audited, not production
> ready. MVP never changes anything: it observes, records evidence and alerts.

## Bahasa Indonesia: ringkasan cepat

```bash
cd maxsec-agent
python -m pip install -e ".[dev]"

maxsec doctor                          # cek platform, tool (wrangler, firebase, gcloud, gh, ...) dan konfigurasi
maxsec host-audit                      # audit keamanan komputer ini (firewall, enkripsi disk, port terbuka, SSH, UAC, ...)
maxsec scan all  C:\repository\main-repo   # secrets, GitHub Actions, Firebase rules, dependency
maxsec cloudflare --zone <ZONE_ID>     # audit Cloudflare read-only (token di env CLOUDFLARE_API_TOKEN)
maxsec daemon --config my.json         # monitoring terus-menerus (24/7)
maxsec status                          # heartbeat, coverage gap, integritas audit log
maxsec stop / maxsec resume            # EMERGENCY STOP
python harness/run_harness.py          # jalankan harness end-to-end (13 skenario)
python -m pytest                       # unit + adversarial test
```

Exit code: `0` aman untuk check yang berjalan, `1` ada temuan ≥ `--fail-on`, `2` error/pelanggaran policy,
`3` (dengan `--strict`) ada check yang tidak bisa diverifikasi. **Data yang tidak ada bukan berarti aman**:
check yang tidak bisa melihat targetnya dilaporkan `UNVERIFIED`, tidak pernah `PASS`.

## What it checks

| Collector | Checks | Source |
|---|---|---|
| `host` (Linux) | firewall (ufw/firewalld), LUKS disk encryption, risky listeners (Redis, Mongo, Docker API, Ollama, RDP, VNC...), sshd hardening incl. `Include`, UID-0 accounts, `/etc/shadow` perms, ASLR | `/proc`, `/etc`, fixed commands |
| `host` (macOS) | Application Firewall, FileVault, Gatekeeper, SIP, risky listeners, sshd | `socketfilterfw`, `fdesetup`, `spctl`, `csrutil`, `lsof` |
| `host` (Windows) | Firewall profiles, Defender real-time + signature age, BitLocker, UAC, SMBv1, risky listeners | `netsh`, `netstat`, `reg`, PowerShell cmdlets |
| `secrets` | private keys, AWS/GitHub/Google/Slack/Stripe tokens, service-account JSON, JWTs, high-entropy credential assignments, `.env` files | built-in scanner, redacted evidence, `maxsec:ignore` suppression |
| `workflows` | unpinned actions, `pull_request_target` pwn-requests, `write-all`/missing permissions, `${{ github.event.* }}` script injection, `curl \| sh` | `.github/workflows/*.yml`, `action.yml` |
| `firebase_rules` | `allow ...: if true`, rules without conditions, test-mode date rules, any-signed-in-user on `{document=**}`, RTDB `.read/.write: true`, hosting headers | `*.rules`, `database.rules.json`, `firebase.json` (static, no production access) |
| `cloudflare` | SSL mode (off/flexible/full), min TLS, Always HTTPS, security level, browser check, TLS 1.3, HSTS, unproxied DNS (origin exposure), sensitive audit-log events | Cloudflare API, **GET only**, scoped token |
| `deps` | unbounded npm versions, missing lockfiles, network fetches in install scripts, unpinned Python requirements, known vulns via `osv-scanner` if installed | manifests + optional OSV |
| `fim` | added/removed/modified files and permission changes vs SHA-256 baseline | local files |

Reports: `text`, `json`, `sarif` (GitHub code scanning), `md`, `html`.

## Security design (enforced in code and tests)

- **Deny by default.** `PolicyEngine` mediates every file read, cloud asset, subprocess and network call.
  Paths are resolved (symlinks followed) and must stay inside `scope.paths`; cloud zones/accounts must be
  registered; unknown commands and parameters starting with `-` are refused. Every decision is audited.
- **No shell.** Only a fixed registry of commands (`src/maxsec/commands.py`) runs, with `shell=False`,
  closed stdin, timeouts, bounded output and a **scrubbed environment** (cloud tokens are not inherited).
- **Secrets never leave redacted.** Findings store only a 4-character preview and a hash. Redaction is applied
  to DB rows, audit log, alerts, reports and AI prompts. The harness checks raw DB bytes for leaks.
- **Tamper-evident audit trail.** SHA-256 hash chain; `maxsec audit verify` detects edits and deletions.
- **Durable, crash-safe scheduler.** SQLite WAL job queue with leases (expired leases are retried),
  exponential backoff, dead-letter after 5 attempts, per-task isolation, heartbeats, stale-heartbeat detection.
- **Emergency stop.** `maxsec stop` cancels queued jobs and halts the scheduler until `maxsec resume`.
- **AI is optional and bounded.** Default `provider: none`. Local providers (Ollama, llama.cpp/LM Studio/vLLM via
  OpenAI-compatible API) on loopback only; cloud endpoints are refused unless `ai.allow_cloud: true`.
  Evidence is wrapped as untrusted data, output is schema-validated, and AI can never change severity, status
  or approve anything. Provider failure does not affect detection.
- **No bypasses.** No credential cracking, no bot-protection/WAF bypass, no automated logins, no writes.

## Configuration

Copy `config/example.config.json` to a private location (outside the repo), then edit `scope`. Tokens are only
read from environment variables (e.g. `CLOUDFLARE_API_TOKEN` with *Zone Settings:Read, DNS:Read, Account Audit
Logs:Read*). State lives in a per-OS user directory (`%LOCALAPPDATA%\maxsec`, `~/Library/Application Support/maxsec`,
`~/.local/state/maxsec`) or `$MAXSEC_STATE_DIR`, created with `0700` permissions on POSIX.

Run as a service: `packaging/maxsec.service` (systemd user unit, hardened), `packaging/com.maxsec.agent.plist`
(launchd), `packaging/install-windows-task.ps1` (per-user Scheduled Task, no elevation).

## Harness and CI

- `tests/`: 87 unit, cross-platform parser and adversarial tests (path traversal, symlink escape, option
  injection, credential env scrubbing, prompt injection, schema smuggling, audit tampering, crash recovery).
  Every OS's host-audit parser is tested on every runner using recorded outputs; the real audit also runs.
- `harness/run_harness.py`: 13 end-to-end scenarios driving the real CLI against synthetic fixtures. Writes
  `harness-report.json` / `.md` and the GitHub job summary.
- Synthetic secrets are assembled at runtime (`harness/synthetic.py`) so nothing credential-shaped is committed.
- `.github/workflows/maxsec-agent-ci.yml`: lint → test matrix (ubuntu/windows/macos × Python 3.10/3.12/3.13) →
  harness → real host audit evidence → self-audit of this repository (Markdown + SARIF). Actions pinned to
  commit SHAs, `contents: read` only, no secrets.

## Not yet implemented (next phases)

Live Firebase/gcloud collectors (IAM, audit logs, App Check) and emulator rule tests (M05), GitHub API
collectors, FastAPI loopback dashboard (M08), desktop/SMTP/Telegram alert sinks, skill registry sandbox (M03),
signed releases/SBOM (M11), and 24/72/168-hour endurance runs.
