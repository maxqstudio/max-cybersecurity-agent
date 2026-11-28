# Authentication and provider integration
Status: planned; documentation reviewed 2026-11-28, live login untested.

## Cloud connections
Wrangler interactive OAuth via official CLI; for daemon use scoped Cloudflare API token. Firebase interactive login via official CLI; use dedicated least-privilege ADC/service identity for daemon, preferably short-lived credentials. gcloud authorization is separate and must be validated. Explicit account, project/zone and resource selection. Separate profiles and OS identities from model processes. Detect expiry and revoked access; no automated MFA bypass. No credentials passed into prompts, logs or subprocess arguments where avoidable. OS vault or protected runtime store; no secrets in repository.

## AI provider authentication matrix
- OpenAI API: user-owned API key. Codex: supported SDK/app-server/CLI as appropriate. For this public local OSS app, investigate official Sign in with ChatGPT (SIWC) plan-usage preview, dynamic registration, system browser consent, PKCE, state/nonce, validated scopes, stable opaque host identity, token rotation and revocation, eligible models only. Do not impersonate Codex or extract its token cache. Eligibility/limits are not guaranteed; disable adapter when unavailable.
- Google Antigravity: official installed CLI/SDK; native Google sign-in only on documented supported surfaces and permitted usage. Headless CLI and SDK auth as documented; use Gemini API key or Google Cloud ADC for supported unattended workloads. No session copying or private endpoints. Gate subscription automation on documented entitlement and terms.
- Claude Code: official unmodified binary, user authenticates directly with Anthropic. Product integration requires applicable Commercial Terms and compliance with provider requirements; no reselling/intermediation. Do not implement third-party Claude.ai login, collect Claude OAuth tokens or route subscription credentials as an API proxy. Optional user-launched native session integration only within allowed conditions; API/Agent SDK provider uses user-owned API key or supported cloud credentials. Unattended subscription-backed integration remains disabled until permitted use is confirmed.
- Ollama / llama.cpp / LM Studio / vLLM: local endpoint; no cloud auth required for offline models; remote endpoints require explicit trust and credentials. Ollama Cloud via supported native auth. 
- Other API providers: user-owned credentials, configured model/endpoint, TLS, egress allowlist, no credential sharing across providers.

## Connection UX
Installed/authenticated/capability status, official login launcher, account selector, test connection, revoke/disconnect, consent and budget settings. Provider-specific login flow is never faked. Local app authentication is separate from provider authentication. Provider refused/unsupported/quota exhausted are distinct statuses. No fallback to bypass restrictions. Cloud payload preview and sanitization; never send raw logs or secrets.

## Execution isolation
Coding agents are tool-capable processes, not ordinary completion APIs. Run only in isolated ephemeral workspaces with no inherited cloud auth, no host filesystem access beyond approved inputs, no arbitrary MCP/tools, and network restricted to provider endpoints; if isolation cannot be enforced, disable unattended integration. Validate outputs as untrusted suggestions. Do not relax vendor safeguards.

## Primary references
- https://developers.openai.com/siwc/token-sharing-open-source
- https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server
- https://antigravity.google/docs/install?tab=cli
- https://antigravity.google/docs/cli/headless/
- https://code.claude.com/docs/en/legal-and-compliance

## Defensive harness constraint
All providers (including official coding-agent runtimes) receive only bounded, typed defensive tasks and sanitized evidence. No arbitrary prompt endpoint, model-controlled tool calls, shell, MCP, host mounts or cloud credentials. Keep adapters disabled until vendor terms AND runtime isolation are verified. A successful login does not grant execution permission. See [DEFENSIVE_HARNESS.md](DEFENSIVE_HARNESS.md).
