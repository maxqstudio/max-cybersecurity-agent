# MaxSec Desktop (Windows)

A desktop app for the MaxSec defensive security agent: an AI agent chat that runs on your
own model (Ollama, llama.cpp, LM Studio or a cloud API) and can audit this computer and scan
your registered folders through a closed set of defensive tools, plus a findings dashboard,
monitoring, reports and local history. **Windows 10/11
only.** On Linux and macOS you keep using the `maxsec` terminal CLI from `../maxsec-agent`.

> **Ringkas (ID):** Unduh `MaxSec-Setup-<versi>.exe`, jalankan installer, lalu buka
> **MaxSec** dari Start menu. Tidak perlu admin dan tidak perlu Python. Klik tombol model
> di kanan atas untuk memilih AI (Ollama lokal, llama.cpp, LM Studio atau API key cloud),
> daftarkan folder proyek di **Pengaturan**, lalu ngobrol dengan agent, misalnya “audit
> komputer ini dan jelaskan yang paling penting”. Semua data tetap di komputer kamu
> (`%LOCALAPPDATA%\maxsec`).

| Agent with tool calls | Model settings |
|---|---|
| ![Agent chat](docs/agent-chat.png) | ![Run settings panel](docs/run-settings.png) |
| **Dashboard** | **Finding + AI analysis** |
| ![Dashboard](docs/dashboard.png) | ![Finding detail](docs/findings.png) |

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
| **Agent** | AI agent chat (Indonesian or English) with streamed answers. The model calls defensive tools (host audit, folder scan, findings, report, history search) and each call shows up as an expandable step with its results. Conversations are kept and listed under *Recent*. With no model configured it works as a command console (“audit komputer ini”, “tampilkan temuan high”, “buat laporan sarif”). |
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

## AI model (run settings panel)

Click the model button in the top bar to open the panel on the right.

| Preset | Endpoint | Notes |
|---|---|---|
| **Ollama** | `http://127.0.0.1:11434` | Recommended. Tool calling works well with `qwen2.5:7b` (or `qwen2.5:3b` on small machines) and `llama3.1:8b`. Ollama must be on this computer. |
| **llama.cpp** | `http://127.0.0.1:8080` | Start `llama-server` with `--jinja` so tool calling is enabled. |
| **LM Studio** | `http://127.0.0.1:1234` | Enable the local server in LM Studio. |
| **Cloud API** | any OpenAI-compatible `https://` URL | Needs the *Allow cloud AI* consent switch and an API key. Only redacted data leaves the machine. |

- The **API key** is stored on this computer only, encrypted with Windows DPAPI for your
  user account (`%LOCALAPPDATA%\maxsec\desktop-secret.json`). It is never shown again,
  never written to history or the audit trail, and never passed to the audit commands.
- **Test connection** sends one synthetic finding to the model and reports the latency.
- **History memory** sends at most N characters of relevant, redacted history snippets
  with each turn (default 1200). Semantic search with a local embedding model is optional.
- If a model does not support tool calling, the agent says so and answers without tools.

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

- **Scoped agent, not a generic chat** (`docs/DEFENSIVE_HARNESS.md`, *Scoped agent chat*).
  Each message is screened before inference: requests for attack material or offensive
  requests without a defensive purpose (exploit, brute force, port scan, phishing, malware,
  bypass and so on) are refused and audited, and the model never sees them. The model can
  only call the closed, read-only tool catalog in `agentchat.py`; arguments are validated
  against strict schemas, folders are picked by registered ID only, and every call is
  audited. Tool output is redacted before it reaches the model. No tool can register
  folders, change settings, resume an emergency stop, run commands or reach the network.
- **No windows popping up.** `MaxSec.exe` is a GUI-subsystem app (checked in CI) and every
  audit command runs with `CREATE_NO_WINDOW`, so no console windows flash during audits.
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
`--port`, `--url-file <file>` (with `--no-window`), `--smoke-test <out.json>` (self-check
used by CI and the build script).

`tests/ui/shots.js` drives every page with Playwright and fails on console/CSP errors,
oversized icons or horizontal overflow. CI runs it in the `desktop-ui-windows` job against
the *installed* app in Edge with a real local model (Ollama + `qwen2.5:3b`), together with
`tests/test_agent_live.py`.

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
