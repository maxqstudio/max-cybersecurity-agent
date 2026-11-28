# MaxSec Desktop (Windows)

A desktop app for the MaxSec defensive security agent, with an agent-style chat, a
findings dashboard, audits and scans, monitoring, reports and local history. **Windows 10/11
only.** On Linux and macOS you keep using the `maxsec` terminal CLI from `../maxsec-agent`.

> **Ringkas (ID):** Unduh `MaxSec-Setup-<versi>.exe`, jalankan installer, lalu buka
> **MaxSec** dari Start menu. Tidak perlu admin dan tidak perlu Python. Daftarkan folder
> proyek di **Pengaturan**, lalu ketik misalnya “audit komputer ini” atau “scan semua di
> proyek-saya” di tab **Agent**. Semua data tetap di komputer kamu
> (`%LOCALAPPDATA%\maxsec`).

| Agent | Dashboard | Findings |
|---|---|---|
| ![Agent chat](docs/agent-chat.png) | ![Dashboard](docs/dashboard.png) | ![Finding detail](docs/findings.png) |

## Install

1. Get `MaxSec-Setup-<version>.exe`, either from the `maxsec-windows-installer` artifact of
   the CI run or by building it yourself (see below).
2. Run it. It installs per user into `%LOCALAPPDATA%\Programs\MaxSec`, with no admin rights,
   and adds a Start menu entry (and a desktop icon if you tick it). The installer is not
   code-signed yet, so SmartScreen may ask you to confirm with **More info → Run anyway**.
3. Open **MaxSec**. The UI opens in its own window (Microsoft Edge app mode, which ships
   with Windows), and closing that window stops the app.

To uninstall, use **Settings → Apps** or *Uninstall MaxSec* in the Start menu. Findings,
history and the audit trail in `%LOCALAPPDATA%\maxsec` are kept on purpose, because they
are evidence. Delete that folder yourself to remove them.

## What's inside

| Tab | What it does |
|---|---|
| **Agent** | Chat-style console (Indonesian or English). Messages map to a *closed* set of defensive tasks: “audit komputer ini”, “scan secrets di repo-a”, “tampilkan temuan high”, “jelaskan 3fa9c1”, “buat laporan sarif”, “status”, “stop”. Sessions are listed on the left and searchable. |
| **Dashboard** | Open findings, critical+high, coverage gaps, audit-chain integrity, severity mix, top findings, agent health, quick actions. |
| **Findings** | Filter/search table; the detail drawer shows the description, remediation, redacted evidence and any local-AI triage note. |
| **Audit & Scan** | Host audit, folder scan (secrets / workflows / Firebase / deps / all), FIM, Cloudflare, one scheduler cycle, plus job history. |
| **Monitoring** | Runs the scheduler while the app is open, and shows heartbeats, schedule and warnings. For 24/7 without the app, use the scheduled task in `../maxsec-agent/packaging/install-windows-task.ps1`. |
| **Reports** | HTML, Markdown, SARIF or JSON, downloaded and saved to `%LOCALAPPDATA%\maxsec\reports`. |
| **History** | Every chat session, CLI run and scheduler result, stored locally (see below). |
| **Audit trail** | The agent's tamper-evident log, with a **Verify** button. |
| **Settings** | Register the project folders that may be scanned, view system info, switch theme and language. |

The red **Emergency stop** button in the top bar is always visible. It cancels queued work,
turns monitoring off and refuses new tasks until you press **Resume**.

## Why this stack

Python stdlib HTTP server on loopback, a vanilla HTML/CSS/JS UI, an Edge app window, and
PyInstaller + Inno Setup for the installer.

- **Same code and rules as the agent.** The UI calls `maxsec` directly in-process, so the
  policy engine, redaction, audit chain and emergency stop are the ones the CLI already uses
  and tests. Nothing is reimplemented.
- **Zero runtime dependencies**, like the agent. There is no Electron/Node runtime, no npm
  tree and no UI framework to keep patched. The only extra tool is PyInstaller (pinned,
  used at build time only).
- **No bundled browser engine.** Edge/WebView2 is already part of Windows 10/11, so the
  installer stays small. If Edge is missing, the default browser is used.
- **Testable in CI.** The same server and UI assets run on every Windows runner, and the
  installer job builds, installs, smoke-tests and uninstalls the real `.exe`.

The PRD mentions FastAPI + React for the M08 dashboard. This app keeps the same shape
(an authenticated loopback UI) without adding those dependencies, so it can move to them
later if the UI outgrows vanilla JS.

## Security model (defensive-only)

- **No free-form chat.** Per `docs/DEFENSIVE_HARNESS.md` there is no generic chat or LLM
  endpoint. `intents.py` routes each message deterministically to a catalog task or a
  read-only view. Offensive or mixed requests (exploit, brute force, port scan, phishing,
  malware, bypass and so on) are refused before anything runs, and the refusal is written to
  the audit trail. Unknown requests are refused too, with no model fallback.
- **Closed task catalog with strict schemas.** Tasks are `host_audit`, `scan`, `fim`,
  `cloudflare` and `scheduler_tick`, and unknown tasks or parameters are rejected.
- **Targets are never free text.** Scans run only on folders registered by hand in
  Settings (or listed in the config file). Whole drives and the home folder are refused, and
  registration is audited.
- **Loopback-only server:** it binds `127.0.0.1` on a random port, and every API call needs a
  per-launch 256-bit token. The token is passed in the URL fragment, so it is never sent over
  the network or logged. The server also checks the Host header against DNS rebinding,
  rejects foreign Origin and `Sec-Fetch-Site` values (CSRF), applies a strict CSP, sends no
  CORS headers, accepts only small JSON bodies with known keys, and serves static files from
  an allowlist.
- **Everything shown is redacted** with the agent's redactor, and the UI inserts data as
  text only, never as HTML.

## Local history (token-frugal recall)

History is kept in `%LOCALAPPDATA%\maxsec\history.db`, a single SQLite file shared with the
CLI and the scheduler. It never leaves the machine.

- **Keyword search** uses SQLite **FTS5** with BM25 ranking (plain `LIKE` if FTS5 is missing).
- **Session summaries are automatic and deterministic**: tasks run, severities seen and
  refusals. They are built without a model call, so they cost zero tokens.
- **AI context is bounded.** When local AI triage is on, the model gets at most
  `history.ai_context_chars` characters (default 1200) of the most relevant redacted
  snippets, inside the same untrusted-evidence block as the finding. It never gets whole
  conversations.
- **Semantic recall is optional and off by default.** Set `history.embeddings.enabled` to
  `true` to use a local Ollama embedding model (`nomic-embed-text`). The endpoint must be
  loopback, vectors are stored in the same SQLite file and ranked by cosine similarity, and
  if Ollama is down, keyword search keeps working.
- **Retention:** `history.retention_days` (default 365). Sessions can also be deleted from
  the History tab.

The CLI reads the same history with `maxsec history list | search <q> | show <id> |
context <q> | stats`.

## Develop

```powershell
cd maxsec-desktop
python -m pip install -e ..\maxsec-agent -e ".[dev]"
python -m maxsec_desktop              # opens the app window
python -m maxsec_desktop --no-window  # prints the URL (with token) instead
python -m pytest
```

Options: `--config <file>` (same JSON config as the CLI), `--state-dir <dir>`, `--browser`,
`--port`, `--smoke-test <out.json>` (self-check used by CI and the build script).

## Build the installer

```powershell
cd maxsec-desktop
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
# -> dist\MaxSec\MaxSec.exe and dist\installer\MaxSec-Setup-<version>.exe
```

The script installs the pinned PyInstaller, builds a windowed `MaxSec.exe`, smoke-tests the
frozen app, and compiles `packaging\windows\installer.iss` with Inno Setup 6 (installing it
via Chocolatey if needed). CI does the same in the `desktop-installer` job and then runs a
silent install, a smoke test of the installed app, and a silent uninstall.
