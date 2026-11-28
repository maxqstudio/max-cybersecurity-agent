# maxsec-agent

**MAX Security Agent** is a local-first, **read-only**, defensive security agent for computers, repositories and cloud
assets that you own or are authorized to audit. It runs on **Windows, Linux and macOS**, needs only Python 3.10+, and has
**zero third-party runtime dependencies**.

> 🇮🇩 **Panduan lengkap Bahasa Indonesia: [README.id.md](README.id.md)**

> 🖥️ **Windows users:** there is a desktop app with an agent-style chat, a dashboard and an installer. See
> [`../maxsec-desktop/README.md`](../maxsec-desktop/README.md). It uses this same agent and the same data.

> **Status:** prototype (v0.1.0). Not independently audited and not production ready. It never changes the systems it
> watches. It observes them, records evidence, reports and alerts. The binding product scope is
> [`../docs/DEFENSIVE_HARNESS.md`](../docs/DEFENSIVE_HARNESS.md). See [Scope and harness contract](#scope-and-harness-contract)
> for what is implemented today and what is not yet.

---

## Contents

1. [What it does](#what-it-does)
2. [Quick start](#quick-start)
3. [Installation](#installation) for Windows, Linux and macOS
4. [Command reference](#command-reference)
5. [Configuration](#configuration)
6. [Continuous monitoring and running as a service](#continuous-monitoring-and-running-as-a-service)
7. [Reports, output and exit codes](#reports-output-and-exit-codes)
8. [Check catalog (every rule)](#check-catalog)
9. [Cloudflare and Firebase](#cloudflare-and-firebase)
10. [Optional AI triage](#optional-ai-triage)
11. [Architecture](#architecture)
12. [Security model](#security-model)
13. [Testing, harness and CI](#testing-harness-and-ci)
14. [Troubleshooting](#troubleshooting)
15. [Scope and harness contract](#scope-and-harness-contract)
16. [Roadmap](#roadmap)

---

## What it does

| Area | What the agent checks | How |
|---|---|---|
| **This computer** | Firewall, disk encryption, risky network services exposed beyond localhost, SSH server hardening, privileged accounts, OS protections (UAC, Defender, BitLocker, SMBv1, SIP, Gatekeeper, FileVault, ASLR) | Fixed, allowlisted OS commands and `/proc`/`/etc` reads. Nothing is changed. |
| **Repositories and folders** | Hard-coded secrets and keys, GitHub Actions supply-chain and injection risks, Firebase Security Rules, dependency hygiene, known vulnerable packages (via `osv-scanner` if installed) | Built-in static scanners |
| **Cloudflare** | SSL/TLS mode, minimum TLS, HTTPS redirects, HSTS, security level, unproxied DNS records (origin exposure), sensitive account audit-log events | Official REST API, **GET requests only**, scoped read-only token |
| **Firebase** | Open Firestore/Storage rules, test-mode rules, over-broad signed-in access, open Realtime Database rules, missing hosting security headers | Static analysis of rules files and `firebase.json`. No production access. |
| **File integrity** | Files added, removed, modified or with changed permissions since a baseline | SHA-256 baseline |
| **Continuous monitoring** | Runs every check on a schedule, deduplicates findings, auto-resolves fixed issues, alerts on new high-severity findings and on degraded coverage | Durable SQLite scheduler with heartbeats and emergency stop |

Principles:

- **Read-only.** The agent never writes to the systems it audits.
- **Deny by default.** It can read only the paths and cloud assets you register.
- **No data is not safe.** If a check cannot observe its target, it reports `UNVERIFIED` and never `PASS`.
- **Secrets are never shown.** Findings keep only a 4-character preview and a hash.

---

## Quick start

```bash
cd maxsec-agent
python -m pip install -e .

maxsec doctor                              # platform, Python, detected tools, config
maxsec host-audit                          # audit this computer
maxsec scan all /path/to/your/repo         # secrets, workflows, Firebase rules, dependencies
maxsec scan all /path/to/your/repo --format html --out report.html
```

On Windows, use PowerShell and a Windows path, for example `maxsec scan all C:\repository\main-repo`.

---

## Installation

Requirements:

- **Python 3.10, 3.11, 3.12 or 3.13.** Check with `python --version`, or `python3 --version` on Linux and macOS.
- **git**, to clone the repo.
- **Optional tools** that add coverage: `osv-scanner` for the dependency vulnerability lookup, plus `wrangler`, `firebase`,
  `gcloud` and `gh`, which `doctor` detects. Every check works without them. A check that needs a missing tool reports
  `UNVERIFIED`.

### Windows (PowerShell)

```powershell
cd C:\repository\main-repo
git checkout main; git pull
cd maxsec-agent
python -m pip install -e .
maxsec --version
maxsec doctor
```

If `maxsec` is not found after installing, either use `python -m maxsec ...` (it works everywhere) or add Python's
`Scripts` folder to `PATH`. Some host checks (BitLocker, SMB configuration) need an **Administrator** PowerShell. Without
it they report `UNVERIFIED` rather than failing.

### Linux

```bash
cd ~/src/max-cybersecurity-agent/maxsec-agent
python3 -m venv .venv && . .venv/bin/activate     # recommended
python -m pip install -e .
maxsec doctor
```

Firewall status via `ufw` usually needs root. Run `sudo -E .venv/bin/maxsec host-audit` for full coverage, or accept
`UNVERIFIED` for that check.

### macOS

```bash
cd ~/src/max-cybersecurity-agent/maxsec-agent
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e .
maxsec doctor
```

### Development install (tests and lint)

```bash
python -m pip install -e ".[dev]"     # adds pytest and ruff (pinned)
```

---

## Command reference

Global options go **before** the command:

| Option | Meaning |
|---|---|
| `--config FILE` | JSON configuration (scope, schedule, AI, alerts). See [Configuration](#configuration). |
| `--state-dir DIR` | Where the database, alerts and baselines are stored. The default is per OS (see below) or `$MAXSEC_STATE_DIR`. |
| `--quiet` | Do not print alerts to the console. |
| `--version` | Print the version. |

Output options shared by `host-audit`, `scan`, `fim check` and `cloudflare`:

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif\|md\|html` | Output format (default `text`) |
| `--out FILE` | Write the report to a file instead of the screen |
| `--fail-on info\|low\|medium\|high\|critical` | Exit with code `1` if any finding is at or above this severity (default from config: `high`) |
| `--strict` | Exit with code `3` if any check is `UNVERIFIED` or `ERROR` |
| `--no-store` | Do not save the results in the state database |

### `maxsec doctor`
Prints the platform, OS, Python version, state directory, configured scope, AI settings, and which optional tools are on
`PATH`. It runs nothing else.

### `maxsec host-audit`
Audits the machine it runs on. The checks depend on the OS (see [Host checks](#host-checks)).

```bash
maxsec host-audit
maxsec host-audit --format html --out host.html
maxsec host-audit --strict --fail-on medium        # for scripts/CI
```

### `maxsec scan <kind> <path>`
Scans a folder or file. `kind` is one of:

| kind | What it scans |
|---|---|
| `secrets` | Every text file under `path` for keys, tokens, passwords and `.env` files |
| `workflows` | `.github/workflows/*.yml` and `action.yml` |
| `firebase` | `*.rules`, `database.rules.json`, `firebase.json` |
| `deps` | `package.json`, `requirements*.txt`, lockfiles, and `osv-scanner` if installed |
| `all` | All of the above |

```bash
maxsec scan all .
maxsec scan secrets ~/projects/app --format json --out secrets.json
maxsec scan workflows . --fail-on medium
```

Without `--config`, the path you pass becomes the only allowed scope. **With** `--config`, the path must be inside
`scope.paths`, otherwise the command is refused (`policy violation`, exit code `2`).

Skipped automatically: `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `.wrangler`,
`.firebase`, `target`, binary files and files over 2 MB. Symlinks that point outside the scope are ignored.

To suppress a known false positive, add `maxsec:ignore` to that line:

```python
EXAMPLE_KEY = "AKIA................"  # maxsec:ignore (documentation example)
```

### `maxsec fim baseline|check`
File integrity monitoring.

```bash
maxsec fim baseline /etc/nginx --baseline nginx-baseline.json     # record SHA-256 of every file
maxsec fim check    /etc/nginx --baseline nginx-baseline.json     # compare later
```

### `maxsec cloudflare`
Read-only Cloudflare posture audit. See [Cloudflare and Firebase](#cloudflare-and-firebase).

```bash
export CLOUDFLARE_API_TOKEN=...            # PowerShell: $env:CLOUDFLARE_API_TOKEN = "..."
maxsec cloudflare --zone <ZONE_ID>
maxsec cloudflare --zone <ZONE_ID> --account <ACCOUNT_ID> --format html --out cf.html
maxsec cloudflare --zone zone-bad --fixture fixtures/cf.json   # offline, no network
```

`--zone` and `--account` can be repeated. `--token-env NAME` reads the token from a different environment variable.

### `maxsec daemon [--once]`
Runs the scheduler (see [Continuous monitoring](#continuous-monitoring-and-running-as-a-service)). `--once` runs one
tick (every task that is due) and exits, which is useful for cron, Task Scheduler or testing.

### `maxsec status`
Shows the JSON health view:

- emergency-stop state
- heartbeats, and stale heartbeats (older than 10 minutes)
- open findings
- coverage gaps (`UNVERIFIED` or `ERROR` checks)
- dead jobs
- audit-chain integrity

The exit code is `2` if the audit chain is broken.

### `maxsec findings [--min-severity S] [--all] [--json]`
Lists stored findings, most severe first. `--all` includes resolved findings.

### `maxsec report [--format md|html|json|sarif] [--out FILE]`
Renders a report from the **stored** database: everything the daemon and previous scans recorded.

### `maxsec stop [--reason TEXT]` / `maxsec resume`
**Emergency stop.** `stop` cancels every queued job and makes the scheduler idle until `resume`. Both are written to the
audit log.

### `maxsec audit verify` / `maxsec audit tail [-n N]`
`verify` re-computes the SHA-256 hash chain of the audit log. Any edited or deleted row is detected (exit code `2`).
`tail` prints the latest entries.

### `maxsec history list|search|show|context|stats`
Local session history, shared with the [desktop app](../maxsec-desktop/README.md) and the scheduler. Every stored
CLI run (`host-audit`, `scan`, `fim check`, `cloudflare`) is appended to a daily `cli-YYYY-MM-DD` session, scheduler
results go to `scheduler-YYYY-MM-DD`, and desktop chats get their own sessions. Text is redacted before it is stored.

| Command | What it shows |
|---|---|
| `maxsec history list [-n 20]` | Recent sessions: id, last update, channel (`cli`, `scheduler`, `desktop`), message count, title and automatic summary |
| `maxsec history search <query> [-n 20]` | Keyword search across all messages (SQLite FTS5 with BM25 ranking, or `LIKE` if FTS5 is unavailable) |
| `maxsec history show <session-id>` | Every message of one session (exit code `2` for an unknown id) |
| `maxsec history context <query>` | Preview of the bounded snippet block the local AI would receive as context for that query |
| `maxsec history stats` | Number of sessions, messages and embeddings, FTS5 and semantic availability, file size, retention |

```bash
maxsec history list
maxsec history search scan
maxsec history show cli-2026-11-28
maxsec history context "workflow injection"
```

If `history.enabled` is `false`, these commands exit with code `2` and the message `history is disabled in the config`.

---

## Configuration

Configuration is a single JSON file. Start from [`config/example.config.json`](config/example.config.json) and keep
your copy **outside the repository**, because it describes your assets.

| OS | Suggested config location |
|---|---|
| Windows | `%APPDATA%\maxsec\config.json` |
| Linux | `~/.config/maxsec/config.json` |
| macOS | `~/.config/maxsec/config.json` |

```jsonc
{
  "scope": {
    "paths": ["C:/repository/main-repo"],       // folders the agent may read (relative = relative to this file)
    "cloudflare_zones": ["<zone id>"],          // zones the Cloudflare collector may query
    "cloudflare_accounts": ["<account id>"],    // accounts whose audit log may be read
    "firebase_projects": [],                    // reserved for live Firebase collectors
    "github_repos": []                          // reserved for GitHub API collectors
  },
  "ai": {
    "provider": "none",                         // none | mock | ollama | openai_compatible
    "endpoint": "http://127.0.0.1:11434",
    "model": "llama3.1:8b",
    "allow_cloud": false,                       // non-loopback AI endpoints refused unless true
    "timeout_seconds": 60,
    "api_key_env": null                         // env var NAME holding an API key, never the key
  },
  "schedule": {
    "tick_seconds": 30,                         // how often the scheduler wakes
    "tasks": {                                  // minutes between runs; 0 disables a task
      "host_audit": 60, "secrets": 360, "workflows": 360, "firebase_rules": 360,
      "deps": 720, "fim": 30, "cloudflare": 30
    }
  },
  "fim": { "paths": [] },                       // folders under file-integrity monitoring (must be in scope)
  "cloudflare": { "token_env": "CLOUDFLARE_API_TOKEN", "fixture": null },
  "alerts": { "min_severity": "high", "console": true, "jsonl": true },
  "history": {
    "enabled": true,                            // keep local session history (history.db)
    "retention_days": 365,                      // older sessions are pruned automatically
    "ai_context": true,                         // give the local AI a few relevant past snippets
    "ai_context_chars": 1200,                   // hard cap on that context, in characters
    "embeddings": {                             // optional semantic recall, off by default
      "enabled": false, "provider": "ollama", "endpoint": "http://127.0.0.1:11434",
      "model": "nomic-embed-text", "timeout_seconds": 15
    }
  },
  "fail_on": "high",                            // default --fail-on
  "audit_retention_rows": 200000                // bounded audit trail
}
```

(The real file is plain JSON. The comments above are only for explanation.)

Rules:

- **Unknown keys are rejected.** A typo such as `"scop"` stops the agent with an error instead of silently running with no
  scope.
- **Secrets never go in the config.** Only the *name* of an environment variable goes there.
- Use forward slashes (`C:/...`) or escaped backslashes (`C:\\...`) for Windows paths in JSON.

#### `history` block

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Store session history in `history.db` in the state directory. `false` turns off recording and the `history` command. |
| `retention_days` | `365` | Sessions older than this are deleted on each scheduler tick |
| `ai_context` | `true` | When AI triage is on, pass the most relevant redacted history snippets to the model |
| `ai_context_chars` | `1200` | Maximum characters of history context per triage call. Whole conversations are never sent. |
| `embeddings.enabled` | `false` | Turn on semantic search with a local embedding model |
| `embeddings.provider` | `ollama` | Only `ollama` is supported |
| `embeddings.endpoint` | `http://127.0.0.1:11434` | Must be a loopback address, otherwise it is refused |
| `embeddings.model` | `nomic-embed-text` | Run `ollama pull nomic-embed-text` first |
| `embeddings.timeout_seconds` | `15` | If the embedder is slow or down, keyword search keeps working |

### State directory

| OS | Default |
|---|---|
| Windows | `%LOCALAPPDATA%\maxsec\` |
| Linux | `$XDG_STATE_HOME/maxsec` or `~/.local/state/maxsec` |
| macOS | `~/Library/Application Support/maxsec` |

Override it with `--state-dir` or `MAXSEC_STATE_DIR`. It contains:

| File | Contents |
|---|---|
| `maxsec.db` (+ `-wal`, `-shm`) | SQLite database: findings, coverage, audit log, jobs, heartbeats, AI triage |
| `history.db` | Session history: CLI runs, scheduler results, desktop chats, optional embeddings (redacted) |
| `alerts.jsonl` | One JSON line per alert (redacted) |
| `fim/*.json` | Baselines created by the daemon's `fim` task |
| `EMERGENCY_STOP` | Present while the emergency stop is active |

On Linux and macOS the directory is created with `0700` permissions, and the host audit flags it if it becomes readable
by others.

---

## Continuous monitoring and running as a service

```bash
maxsec --config ~/.config/maxsec/config.json daemon          # runs until Ctrl+C / SIGTERM
maxsec --config ~/.config/maxsec/config.json daemon --once   # one tick, then exit
```

How the scheduler works:

1. On every tick (`schedule.tick_seconds`), each task whose interval has elapsed is put on a **durable queue** in SQLite.
2. A job is leased and run. If the process crashes, the lease expires and the job is retried.
3. A failure retries with **exponential backoff** (30 s, 60 s, 120 s, ... up to 1 h). After 5 attempts the job is marked
   `dead` and shows in `status`.
4. One failing task never stops the others. Failures raise a `DEGRADED` alert.
5. New findings are stored and deduplicated by fingerprint. A finding that disappears is marked `resolved`, and it is
   re-opened if it comes back.
6. New findings at or above `alerts.min_severity` are alerted (console and `alerts.jsonl`).
7. A heartbeat is written every tick. `maxsec status` reports it as stale after 10 minutes.

### Linux (systemd user service)

```bash
mkdir -p ~/.config/systemd/user ~/.config/maxsec
cp packaging/maxsec.service ~/.config/systemd/user/
cp config/example.config.json ~/.config/maxsec/config.json   # then edit scope
systemctl --user daemon-reload
systemctl --user enable --now maxsec
loginctl enable-linger "$USER"        # keep running after logout
journalctl --user -u maxsec -f        # logs
```

The unit is hardened: `NoNewPrivileges`, `ProtectSystem=strict`, read-only home except the state dir, and a 512 MB
memory cap. It expects `maxsec` at `~/.local/bin/maxsec`. Adjust `ExecStart` if you use a venv.

### macOS (launchd)

```bash
cp packaging/com.maxsec.agent.plist ~/Library/LaunchAgents/
# edit the two /Users/YOUR_USER/... paths inside the plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.maxsec.agent.plist
launchctl bootout   gui/$(id -u)/com.maxsec.agent        # to stop/remove
```

### Windows (Task Scheduler, per user, no elevation)

```powershell
powershell -File packaging\install-windows-task.ps1 -Config "$env:APPDATA\maxsec\config.json"
Get-ScheduledTask -TaskName MaxSecAgent
Unregister-ScheduledTask -TaskName MaxSecAgent      # to remove
```

---

## Reports, output and exit codes

| Format | Use |
|---|---|
| `text` | Human-readable summary in the terminal (default) |
| `json` | Full machine-readable report: summary, coverage and every check and finding |
| `sarif` | SARIF 2.1.0 for GitHub code scanning and IDE viewers, with stable `partialFingerprints` |
| `md` | Markdown, for PR comments or job summaries |
| `html` | Self-contained page with light and dark mode and a strict CSP. Opens in any browser. |

Each check reports one status:

| Status | Meaning |
|---|---|
| `pass` | Observed and compliant |
| `fail` | Observed and has findings |
| `unverified` | Could not be observed (missing tool, no permission, unsupported plan, unrecognized output). **Not safe.** |
| `error` | The check itself crashed. This is a bug, reported as degraded. |
| `skipped` | Not applicable (for example no workflow files, or a POSIX-only check on Windows) |

Exit codes:

| Code | Meaning |
|---|---|
| `0` | No finding at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Error or policy violation (out-of-scope path or asset, bad config, broken audit chain) |
| `3` | With `--strict`: some check was `unverified` or `error` |

Severities: `info`, `low`, `medium`, `high`, `critical`.

---

## Check catalog

### Host checks

| Rule | Severity | Platforms | Meaning |
|---|---|---|---|
| HOST001 | high or medium | all | Host firewall is off (ufw or firewalld on Linux, Application Firewall on macOS, any Windows Firewall profile) |
| HOST002 | medium or high | all | No disk encryption (LUKS on Linux, FileVault on macOS, BitLocker on Windows) |
| HOST010 | low to critical | all | A risky service listens beyond localhost: FTP, Telnet, SMB, MSSQL, Docker API (2375), MySQL, RDP, PostgreSQL, VNC, Redis, Elasticsearch, Memcached, **Ollama API (11434)**, MongoDB |
| HOST020 | high | Linux, macOS | `PermitRootLogin yes` |
| HOST021 | medium | Linux, macOS | `PasswordAuthentication yes` |
| HOST022 | critical | Linux, macOS | `PermitEmptyPasswords yes` |
| HOST030 | critical | Linux | Non-root account with UID 0 |
| HOST031 | critical | Linux | `/etc/shadow` world-readable |
| HOST040 | medium | Linux | ASLR not fully enabled |
| HOST050 | medium | macOS | Gatekeeper disabled |
| HOST051 | high | macOS | System Integrity Protection disabled |
| HOST060 | high | Windows | Defender real-time protection off |
| HOST061 | medium | Windows | Antivirus signatures older than 7 days |
| HOST062 | high | Windows | UAC disabled |
| HOST063 | high | Windows | SMBv1 server enabled |
| HOST070 | medium | Linux, macOS | Agent state directory readable by other users |

sshd parsing follows OpenSSH semantics: the first value wins, `Include` drop-ins are followed, and `Match` blocks are not
treated as global settings.

### Secrets

| Rule | Severity | Detects |
|---|---|---|
| SEC001 | critical | Private key blocks (RSA, EC, DSA, OpenSSH, PGP) |
| SEC002 | high | AWS access key IDs |
| SEC003 | critical | GitHub tokens (`ghp_`, `gho_`, `ghs_`, `github_pat_`...) |
| SEC004 | high | Google API keys (used by Firebase web configs) |
| SEC005 | high | Slack tokens |
| SEC006 | critical | Stripe live secret keys |
| SEC007 | critical | Google service-account JSON |
| SEC008 | medium | JSON Web Tokens |
| SEC009 | high | Hard-coded `api_key`, `password`, `client_secret`, `cloudflare_api_token`... with high entropy (placeholders such as `changeme` are ignored) |
| SEC010 | medium | `Authorization: Bearer ...` in text |
| SEC100 | medium | `.env`, `.env.local`, `.env.production` or `.dev.vars` present in the tree |

### GitHub Actions

| Rule | Severity | Detects |
|---|---|---|
| WF001 | medium | `uses:` not pinned to a 40-character commit SHA (or container not pinned to `@sha256`) |
| WF002 | critical or low | `pull_request_target` that checks out PR code (critical, a "pwn request"), or `pull_request_target` in use at all (low) |
| WF003 | high | `permissions: write-all` |
| WF004 | medium | No top-level `permissions:` block |
| WF005 | high | `${{ github.event.*.title/body/... }}` or `github.head_ref` inside a `run:` script (script injection) |
| WF006 | medium | `curl ... \| sh` / `wget ... \| bash` |

### Firebase

| Rule | Severity | Detects |
|---|---|---|
| FB001 | critical (write) or high (read) | `allow ...: if true;` or `allow ...;` with no condition |
| FB002 | high or low | Test-mode `request.time < timestamp.date(...)` rule (high while still open, low once expired) |
| FB003 | medium or high | `match /{document=**}` with only `request.auth != null` (any account can read or write everything) |
| FB004 | critical or high | Realtime Database `.write: true` / `.read: true` |
| FB005 | low or info | `firebase.json` hosting without `Content-Security-Policy`, `X-Content-Type-Options` or `X-Frame-Options` |

### Cloudflare

| Rule | Severity | Detects |
|---|---|---|
| CF001 | critical, high or low | SSL mode `off`, `flexible` or `full` (recommend Full strict) |
| CF002 | medium | Minimum TLS 1.0 or 1.1 |
| CF003 | medium | Always Use HTTPS off |
| CF004 | medium | Security level `essentially_off` |
| CF005 | low | Browser Integrity Check off |
| CF006 | low | TLS 1.3 off |
| CF007 | low | HSTS not enabled |
| CF010 | medium or info | A, AAAA or CNAME record not proxied (medium for names like `origin`, `admin`, `dev`, `staging`) |
| CF020 | medium | Sensitive account events in the last 24 h (token create or roll, member add, 2FA disable, WAF disable...) |

### Dependencies

| Rule | Severity | Detects |
|---|---|---|
| DEP001 | medium | npm dependency `*`, `latest`, empty, or a git or URL source |
| DEP002 | low | `package.json` without a lockfile |
| DEP003 | high | `preinstall`, `install` or `postinstall` script that downloads content |
| DEP004 | low | Python requirement without `==` |
| DEP010 | medium or high | Known vulnerabilities reported by `osv-scanner` |

### File integrity

| Rule | Severity | Detects |
|---|---|---|
| FIM001 | medium | File removed |
| FIM002 | low | File added |
| FIM003 | medium | File content modified |
| FIM004 | medium | Permissions changed |

---

## Cloudflare and Firebase

### Cloudflare

1. In the Cloudflare dashboard, create an **API token** (not the Global API Key) with only these permissions:
   - Zone → Zone Settings → Read
   - Zone → DNS → Read
   - Account → Account Audit Logs → Read (optional, for `--account`)
2. Put it in an environment variable. Never put it in the config or the repo.
   - Linux and macOS: `export CLOUDFLARE_API_TOKEN=...`
   - PowerShell: `$env:CLOUDFLARE_API_TOKEN = "..."`
3. Run `maxsec cloudflare --zone <ZONE_ID>`. For the daemon, add the zone to `scope.cloudflare_zones`.

Guarantees:

- **GET only.**
- The only allowed host is `api.cloudflare.com`, over HTTPS.
- The token is read at call time and is never logged or passed to subprocesses or AI.
- `401` or `403` responses become `UNVERIFIED` ("token lacks permission or plan does not include it").

### Firebase

Today Firebase coverage is **static**. Point `scan firebase` (or `scan all`) at a project folder that contains
`firestore.rules`, `storage.rules`, `database.rules.json` or `firebase.json`. No Firebase or Google Cloud API is called
and no production data is touched. Live collectors (IAM, audit logs, App Check, emulator rule tests) are on the
[roadmap](#roadmap).

---

## Optional AI triage

AI is **off by default** (`"provider": "none"`). When it is on, every new finding of medium severity or above gets a
short triage note (summary, priority p1 to p4, confidence), stored next to the finding.

| Provider | Config |
|---|---|
| Ollama (local) | `"provider": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "llama3.1:8b"` |
| llama.cpp server, LM Studio, vLLM (local) | `"provider": "openai_compatible", "endpoint": "http://127.0.0.1:8080", "model": "..."` |
| Cloud OpenAI-compatible API | Requires `"allow_cloud": true`, an `https` endpoint, and `"api_key_env": "NAME_OF_ENV_VAR"` |

If `history.ai_context` is on, the prompt also carries up to `history.ai_context_chars` characters of the most relevant
redacted history snippets, inside the same untrusted-evidence block. `maxsec history context <query>` shows exactly what
that block would contain.

Enforced guarantees:

- Only loopback endpoints are allowed unless `allow_cloud` is `true`.
- The payload is redacted, and evidence is wrapped as untrusted data. Attacker text cannot close the wrapper.
- Output must match a strict JSON schema. Any other field (`severity`, `status`, `approve`, `execute`...) is dropped.
- **AI never changes a finding's severity or status, never approves anything and has no tools.**
- If the model is down or returns junk, triage is marked `unavailable` or `invalid`, and detection continues unaffected.

Per [DEFENSIVE_HARNESS.md](../docs/DEFENSIVE_HARNESS.md), keep cloud AI disabled until the typed task catalog is in place
(see [Scope](#scope-and-harness-contract)).

---

## Architecture

```
            ┌───────────── maxsec CLI / daemon (scheduler, heartbeats, emergency stop) ─────────────┐
            │                                                                                       │
 config ──▶ PolicyEngine (deny by default: path scope, asset allowlist, command registry, egress) ──┼──▶ audit log
            │        │                    │                         │                               │    (hash chain)
            │   collectors          SafeRunner                 HTTP (GET)                            │
            │  host, secrets,     fixed argv, no shell,      api.cloudflare.com                      │
            │  workflows, deps,   scrubbed env, timeout                                              │
            │  firebase, fim,                                                                        │
            │  cloudflare                                                                            │
            │        ▼                                                                               │
            │  CollectorReport ─▶ redaction ─▶ Store (SQLite WAL) ─▶ dedup / resolve / coverage      │
            │                                        │                                               │
            │                                        ├─▶ Alerter (console, alerts.jsonl)             │
            │                                        └─▶ AIGateway (optional, local-only, annotate)  │
            │                                                                                       │
            └──────────── reports: text / json / sarif / md / html ─────────────────────────────────┘
```

| Module | Responsibility |
|---|---|
| `policy.py` | `PolicyEngine`: `check_path`, `check_asset`, `check_command`, `check_command_param`, `check_egress`. Every decision is audited. |
| `commands.py` | Fixed allowlist of OS commands per platform. This is the only thing the agent can execute. |
| `runner.py` | `SafeRunner`: `shell=False`, closed stdin, timeouts, 1 MB output cap, environment scrubbed of credentials. `FakeRunner` for tests. |
| `collectors/` | `host`, `secrets`, `workflows`, `firebase_rules`, `cloudflare`, `deps`, `fim`, all read-only |
| `models.py` | `Finding`, `CheckResult`, `CollectorReport`, `Severity`, `CheckStatus`, stable fingerprints |
| `patterns.py`, `redact.py` | Secret patterns, entropy, placeholder filter, redaction of text and objects |
| `store.py` | SQLite (WAL): findings, coverage, hash-chained audit log, job queue with leases and backoff, heartbeats, triage |
| `agent.py` | Orchestrator: task dispatch, scheduling, ingestion, alerts, emergency stop, status and watchdog |
| `alerts.py` | Console and JSONL alert sinks, always redacted |
| `ai/` | `AIGateway` plus providers (mock, Ollama, OpenAI-compatible) |
| `report.py` | JSON, SARIF 2.1.0, Markdown, HTML renderers |
| `cli.py` | Command-line interface |

---

## Security model

| Threat | Control |
|---|---|
| Reading outside approved folders (`..`, symlinks, sibling prefixes, NUL bytes) | Paths are fully resolved and must be inside a `scope.paths` root. Tested. |
| Querying cloud assets you did not register | `check_asset` allowlist. Malformed IDs (`..`, `;`, leading `-`) rejected **before** any request. |
| Command injection | Fixed argv registry, `shell=False`, parameters starting with `-` or containing control characters refused |
| Credential leakage to child processes | Environment scrubbed down to `PATH`/`SYSTEMROOT`-style variables only. `CLOUDFLARE_API_TOKEN`, `GITHUB_TOKEN` and `GOOGLE_APPLICATION_CREDENTIALS` are not inherited. |
| Secrets in output | Redaction applied to findings, DB rows, audit log, alerts, reports and AI prompts. The harness scans the raw DB bytes. |
| Audit-log tampering | SHA-256 hash chain, with edits and deletions detected by `audit verify` and `status` |
| Silent loss of coverage | `UNVERIFIED`/`ERROR` statuses, `DEGRADED` alerts, stale-heartbeat detection, dead-job count |
| Crash or partial run | Durable queue with lease expiry, retries with backoff, per-task isolation |
| Prompt injection via logs or code | Evidence wrapped as untrusted, schema-validated output, AI cannot change findings |
| Runaway agent | `maxsec stop` emergency stop cancels queued work. The service unit has memory and privilege limits. |

What it does **not** do, by design: no exploitation, no credential attacks or brute force, no port scanning of other
machines (only its *own* listening sockets are read), no bypass of WAF or bot protection, no automated logins to
third-party accounts, and no writes or deployments.

---

## Testing, harness and CI

```bash
python -m pip install -e ".[dev]"
python -m pytest                          # 103 unit, cross-platform parser and adversarial tests
python harness/run_harness.py             # 13 end-to-end scenarios against the real CLI
python harness/run_harness.py -k scope    # run matching scenarios only
python -m ruff check .                    # lint
```

`harness/run_harness.py` builds synthetic vulnerable and clean projects in a temporary folder, drives `python -m maxsec`
as a subprocess and writes `harness-out/harness-report.json` and `harness-report.md`. On GitHub it also writes the job
summary. Its scenarios:

| Scenario | Proves |
|---|---|
| doctor | Platform and tool detection works |
| host_audit | The real host audit completes on this OS with no crashed check |
| detect_vulnerable | Every seeded weakness is detected |
| clean_no_false_positives | A hardened project yields no findings at `low` or above |
| no_secret_leak | No raw secret in any output format, the DB file, alerts or the audit log |
| scope_denial | Path escapes and unregistered cloud assets are refused (exit 2) |
| cloudflare_offline | Good zone passes, bad zone finds issues, `403` becomes `UNVERIFIED` |
| daemon_cycle | One tick runs every task, respects intervals, writes heartbeats |
| emergency_stop | Stop halts work, resume restores it |
| audit_tamper | An edited audit row is detected |
| fim | Modified and added files are detected |
| ai_prompt_injection | AI cannot change findings, the secret is redacted, cloud AI is refused |
| sarif_export | SARIF 2.1.0 is well-formed |

Synthetic secret-shaped values are assembled at runtime in `harness/synthetic.py`, so nothing credential-like is
committed.

**CI** (`.github/workflows/maxsec-agent-ci.yml`) runs on every push and PR that touches `maxsec-agent/`, plus weekly:

1. **Lint** with ruff and compileall.
2. **Test matrix**: ubuntu, windows and macos × Python 3.10, 3.12 and 3.13. Each runs pytest, the harness, and a real host
   audit, and uploads the evidence as artifacts.
3. **Self-audit**: `maxsec scan all` on this repository (Markdown summary and SARIF artifact). The build fails on any
   `high` finding.

All actions are pinned to commit SHAs, the token is `contents: read`, and no secrets are used.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `maxsec: command not found` / not recognized | Use `python -m maxsec ...`, or add Python's `Scripts` (Windows) or `~/.local/bin` (Linux/macOS) to `PATH` |
| `policy violation: fs.read denied ... outside approved scope` | The path is not inside `scope.paths` of your `--config`. Add it, or run without `--config`. |
| `error: ValueError: unknown config keys` | Typo in the config file. Only the keys shown in [Configuration](#configuration) are allowed. |
| Host check shows `unverified` | The tool is missing or needs admin/root (ufw, BitLocker, SMB). Run elevated, or accept the gap. It is reported honestly. |
| Cloudflare checks `unverified` with HTTP 403 | The token is missing a permission (see [Cloudflare](#cloudflare)). |
| `deps.vulnerabilities` unverified | Install [`osv-scanner`](https://github.com/google/osv-scanner) to enable the vulnerability lookup |
| False positive on a test fixture | Add `maxsec:ignore` to the line |
| `status` reports a stale heartbeat | The daemon is not running, or is blocked. Check the service logs. |
| `audit verify` fails | The database was modified outside the agent. Treat it as an incident. |
| Start fresh | Stop the daemon and delete the state directory |

---

## Scope and harness contract

[`docs/DEFENSIVE_HARNESS.md`](../docs/DEFENSIVE_HARNESS.md) is the mandatory, highest-level product constraint.
Current status against it:

| Contract item | Status in v0.1.0 |
|---|---|
| Defensive only, no offensive features | ✅ No exploit, credential-attack, scanning-of-others, bypass or write capability exists |
| Production read-only | ✅ All collectors are read-only. Cloudflare is GET-only. |
| Fixed executables, no shell, no inherited credentials, path and symlink checks | ✅ `commands.py`, `SafeRunner`, `PolicyEngine` |
| Registered assets only, malformed IDs rejected | ✅ `check_asset` |
| Tamper-evident audit, emergency stop, degraded status, no silent fail-open | ✅ |
| Model has no tools or credentials, strict output schema, AI cannot authorize | ✅ for the triage gateway |
| External inference disabled by default | ✅ `allow_cloud: false` |
| **Closed typed task catalog (MONITOR, STATIC_AUDIT, ...) and operation-ID broker** | 🟡 Partial. The [desktop app](../maxsec-desktop/README.md) routes every chat message to a closed task set with strict parameter schemas and refuses everything else. The CLI and scheduler are a fixed command set, but not yet modelled as the full typed catalog with an operation-ID broker. |
| **Separate inference worker process / sandboxed scanners** | ⏳ Not yet. AI runs in-process (local loopback only). |
| Skill registry, quarantine and pinning | ⏳ Not yet (`skills.lock` stays empty) |
| Bounded defensive validation with stop-on-finding latch | ⏳ Not implemented. No active testing capability exists at all. |

The contract says enforcement must be in place before connectors or AI are enabled. Until the ⏳ items land, treat the
live Cloudflare collector and AI triage as **experimental** and keep `ai.provider` set to `none` for unattended use.

---

## Roadmap

- ✅ **Windows desktop app.** Shipped in [`../maxsec-desktop`](../maxsec-desktop/README.md). It is Windows-only for now;
  Linux and macOS use the CLI.
- Typed task catalog and operation broker, per DEFENSIVE_HARNESS.md.
- Live Firebase and Google Cloud collectors (IAM, audit logs, App Check) and emulator rule tests.
- GitHub API collectors (branch protection, secret scanning alerts, Dependabot).
- System notifications and opt-in SMTP/Telegram alerts with redacted payloads.
- Skill registry with quarantine, pinning and sandbox.
- Signed releases, SBOM, 24/72/168-hour endurance runs.

License: pending owner approval (Apache-2.0 proposed).
