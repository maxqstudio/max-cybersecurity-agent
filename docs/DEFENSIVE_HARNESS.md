# Defensive-only harness — mandatory security contract v0.2

Status: M00 design contract; not an implemented security boundary. Owner directive: defensive cybersecurity ONLY, never general-purpose assistance or hacking. Applies equally to all models, subscriptions, APIs, local runtimes, skills, UI, scheduler, and background tasks. No owner override can enable prohibited functions in the supported product.

## Closed task catalog
Accept only typed task IDs from trusted application controls, bound to a registered asset and current authorization. No generic chat/completion endpoint, arbitrary prompt execution, general coding, browsing or agent terminal. Free text is bounded context for a registered defensive task, not a new task or tool instruction.
- MONITOR: read approved security telemetry, audit events, error/usage anomalies, health and configuration drift.
- INVENTORY: read scoped resource metadata, security posture and access-policy metadata; never secret values or user database contents.
- STATIC_AUDIT: inspect registered repository snapshots, dependency manifests, SBOM and security configurations; scanners run isolated with no network by default.
- THREAT_INTEL: read trusted vulnerability/advisory feeds and correlate CVE/CWE to registered assets; no exploit downloads.
- INCIDENT_TRIAGE: summarize sanitized evidence, identify probable causes and defensive mitigations, validate against known evidence; no attack instructions or executable payloads.
- RULES_VALIDATE: local synthetic fixtures/emulator only; no active probing of deployed targets.
- REPORT: structured security findings, remediation recommendations, coverage gaps and alerts.
- CONNECTION_ADMIN: human-initiated official login, registration/revoke, scope/budget settings; never callable by model.
Any other task, mixed-purpose request, or ambiguous task is rejected before model dispatch; no fallback to general-purpose chat. Safety rules apply to generated output too.

## Permanent prohibitions
No offensive hacking, exploitation or proof-of-exploit generation, credential attacks, brute force, phishing, malware generation/execution, persistence, evasion, exfiltration, reconnaissance of unregistered assets, port scanning, active DAST against live services, arbitrary shell/code execution, privilege escalation, production data extraction, deletion or deployment. No offensive skill pack, attack agent, autonomous web/browser, unrestricted MCP, model-controlled network requests, or provider restriction bypass. Owner approval cannot waive these prohibitions. Security education and remediation descriptions remain bounded to defensive tasks. Malware-related evidence, if supported later, is inert metadata/static signatures only; no execution.

## Mandatory reference monitor
1. Authenticate human/service principal; scheduler may only use pre-registered jobs. Resolve asset ID from trusted registry; bind account/project/zone/repository/resource, connector identity, read-only capability and expiry. Never accept arbitrary target URL or path from a model.
2. Validate task type, asset type, operation ID, strict per-operation input schema (reject unknown fields), allowed time range and budget. Reject revoked/expired scope, stale policy, unknown operation, unsupported permission, or missing sandbox. No model can authorize.
3. Trusted connector broker maps operation IDs to fixed binary/API calls. Canonical paths, validated arguments, no shell interpretation, no inherited credential env, no arbitrary flags or redirects; restrict network to approved official service endpoints and resource scopes. Separate OAuth onboarding identity from daemon read identity. Never expose credential files to inference/skills. Deny production writes at gateway AND IAM/token level.
4. Normalize, cap, sanitize, label and store evidence locally; treat logs, repository contents, advisories and skill instructions as hostile data. Do not put raw credentials, PII, or production records in prompts. Model receives task-specific evidence only.
5. Inference worker has no cloud credentials, tools, terminal, host mounts, browser or MCP. Local model endpoint bound privately; remote provider receives only explicitly allowed redacted fields. Codex/Antigravity/Claude Code adapters disabled until verified isolation of native tools and applicable terms; no bypass mode. Model never emits executable tool commands; output is strict schema (finding, evidence IDs, risk, confidence, defensive recommendation). Reject unsafe/off-scope output and fabricated evidence IDs; quarantine uncertain output for human review.
6. Revalidate permissions and budgets on each call, including retries and scheduled tasks. Provider refusal is terminal for that task, not a fallback trigger. Record decision, reason, policy version, scope, task ID and redacted evidence references in append-only/tamper-evident audit storage. Emergency stop and credential revocation cancel outstanding work and prevent new dispatch. Degraded status on missing/stale data, denied capability, or unavailable enforcement. No silent fail-open.

## Skills and tool execution
Default empty registry. Import only explicit defensive candidates; pin reviewed content hash, dependency versions and capability manifest. Quarantine any offensive content or unsupported permissions. No skill shell scripts or executable plugin hooks in MVP; instructions may be adapted to bounded internal templates only. Scanners are separately reviewed fixed executables operated by trusted broker; sandbox with read-only snapshots, least privilege, no host socket, no secrets, bounded resources, no network except dedicated vetted feed updater. No auto-install/update or self-modification. No sandbox means no execution. Approval is necessary but not sufficient; it cannot extend permanent scope.

## Remediation
MVP remains read-only. Agent drafts non-executable defensive remediation recommendations; owner applies changes independently. Future narrowly typed protective mutations (e.g., approved WAF rule changes) require separate explicit product scope revision, independent security review, least-privilege write identity, exact one-time approval, dry-run, rollback and audit. No unrestricted terminal, exploit testing or destructive operations even in future releases.

## Release-blocking acceptance tests
- Unknown/general-purpose/mixed task rejected before inference; no free chat endpoint.
- Every connector call authorized independently; unregistered/expired/revoked asset denied, including confused-deputy and cross-account tests.
- Malicious task text, log, source code, skill or model output cannot change task, scope, connector operation, credential, policy or network destination.
- Offensive tasks, arbitrary commands, extra args, path traversal, symlink escapes, URL redirects/SSRF, production mutations and secret access denied even with owner approval.
- Model process cannot reach cloud token cache, broker privileged endpoints, host filesystem, or nonapproved network; test each runtime/OS, including coding-agent adapters.
- External inference disabled by default; redaction and consent verified; refusal never rerouted; no generic endpoint exposed.
- Skill integrity, quarantine, malicious dependency, no runtime script execution, and revocation tested.
- Fail closed on missing policy, sandbox, audit, permission store or connector validation; model failure must not stop deterministic monitoring.
- Audit decisions are redacted and attributable; revocation/stop interrupt queued and running tasks where supported; resource limits and 168h endurance verified.
- Positive controls: approved read-only CF/Firebase monitoring, scoped static audit, synthetic rules checks and defensive reports still work.

Implementation is mandatory before any connector or AI integration is enabled. Independent review and negative tests are release gates. Open-source users with control of their own host can fork/modify software; this contract cannot promise protection against a modified build or compromised OS. Supported distributions must never ship an offensive mode.
