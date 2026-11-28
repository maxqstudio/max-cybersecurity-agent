# PRD v0.1 — MAX Cybersecurity Agent
Status: proposed baseline, M00. Public source; private runtime state. No operational claims.

## Binding scope
[Defensive-only harness](DEFENSIVE_HARNESS.md) is mandatory across providers, tasks, skills and connectors. Closed task catalog; no general-purpose AI or offensive functionality; bounded defensive tests only against approved isolated staging/emulators with synthetic fixtures and stop-on-finding. MVP model has no tool access. No owner override of permanent prohibitions.

## Product
Local-first defensive SOC for explicitly authorized assets, running continuously on Windows, Linux and macOS. Python core, FastAPI loopback dashboard, React/TypeScript UI, SQLite WAL, durable scheduler and queue, OS service supervisor. Prefer Linux for unattended service; validate each OS separately. Initial target 16 GB RAM / 8 GB VRAM, one active model, bounded context and concurrency. No required hosted backend.

## Requirements
- Connection Manager: detect installed Wrangler, Firebase, gcloud and GitHub CLI; official interactive browser login, logout, account and project selection, per-profile isolated credentials, capability checks and reauth notifications. Use separate least-privilege monitoring identities for unattended tasks; no broad owner OAuth for daemon. Discover metadata only until owner registers explicit target scopes.
- Cloudflare: Wrangler worker logs, deployment/version history and resource inventory; scoped API for DNS, WAF, audit events, usage, R2/D1/KV configuration. Mark unsupported datasets and plan restrictions explicitly.
- Firebase: Firebase CLI for project/app/functions inventory and logs; gcloud and Google APIs for IAM, audit logs, metrics, Security Rules drift, Auth, App Check, Firestore, Storage and billing when available. Test rules using local emulators, never production writes in MVP.
- GitHub/local: read-only repository and dependency audit, Gitleaks, Semgrep, Trivy, OSV-Scanner, Syft; sanitized evidence and source attribution. No arbitrary shell or arbitrary network targets.
- AI provider gateway: native OpenAI, Anthropic, Gemini; OpenAI-compatible DeepInfra, OpenRouter, custom endpoints, vLLM/LM Studio; Ollama native, llama.cpp server; optional Workers AI and official coding-agent authentication adapters per AUTH.md. Model catalog, capability negotiation, usage limits, timeout, cancellation and explicit fallback policy. Default local-only inference; cloud opt-in per data class. No fallback after policy refusal to evade safeguards.
- Skill registry: SKILL.md plus enforced capabilities, quarantine, audit, pin commit and hash, explicit approval, sandbox, revocation and rollback. No automatic execution of downloaded instructions.
- Detection: deterministic thresholds, drift, deduplication, baselines and backpressure. AI handles bounded triage/reporting with structured output; never grants permissions or confirms unsupported findings. Evidence links, confidence and UNVERIFIED states.
- Dashboard: Overview, Assets, Connections, Monitoring, Incidents, Vulnerabilities, Code Audit, Threat Intelligence, AI Providers, Skills, Approvals, Reports, Audit Trail, Settings. Display stale/partial/missing source coverage. Dashboard local authenticated session, loopback binding, CSRF and origin checks.
- Alerts: local desktop, optional SMTP/Telegram with sanitized payload and opt-in. Separate heartbeat channel when possible; stale heartbeat signals degraded coverage.
- Incident lifecycle: detected, triage, analysis, validation, confirmed/unverified, owner review, remediation verification, closed. MVP read-only. Future protective mutations only via separate approved scope revision, narrowly scoped credential, exact approval, dry-run and rollback. Offensive operations are permanently excluded.

## Architecture
Collectors -> normalized/redacted evidence -> deterministic detection -> durable queue -> AI gateway -> evidence validation -> incident database -> dashboard/alerts.
Policy engine mediates every tool call; AI runtime has no cloud credentials, no unrestricted tools and no access to credential stores. Separate collector, inference and sandbox execution identities. Local-only means no external AI traffic, not no monitoring network traffic. External processing requires user consent and redaction.

## Schedule (configurable)
Worker streaming where available; metrics/errors 1–5 min, audit logs 5 min, IAM 15 min, drift 30 min, vulnerability feeds 6 h, daily reports. Backoff, quota/budget ceilings, cursor checkpointing, explicit gaps and source availability.

## Non-goals
General-purpose assistance, unapproved targets, all offensive operations and active probing of production or unapproved assets, production changes in MVP, model-based permission decisions, credential extraction, hidden telemetry, provider policy bypass, guaranteed detection or 100% safe skills.

## Acceptance
Mock-based integration and adversarial tests; no production secrets in CI. Offline inference, provider switching and refusal handling, credential isolation, scope denial, prompt injection resistance, skill integrity, crash recovery, deduplication, degraded-state alerts, disk limits, emergency stop, 24/72/168-hour endurance, platform-specific packaging. No release until evidence-backed security acceptance; no data is not safe.

## Defensive validation and closure
Use only predefined non-destructive checks on explicitly approved isolated staging or emulators, synthetic identities/data, bounded requests and an expiring approval. Stop at the first indication of a flaw; persist a durable stop latch, cancel pending probes and forbid escalation. Analyze existing evidence, draft security fixes and regression tests, then require owner-reviewed remediation and a fresh bounded retest before closure. Production stays passive/read-only in MVP.
