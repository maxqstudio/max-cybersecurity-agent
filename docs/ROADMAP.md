# Roadmap v0.1
All phases planned, owner acceptance required. No automatic merge or deployment. Each phase needs a scoped PR, tests, evidence and documented limitations.

| Phase | Deliverable | Acceptance gate |
|---|---|---|
| M00 | PRD, threat model, policy and public repo hygiene | Owner review, no secrets |
| M01 | Defensive-only policy reference monitor FIRST; local core, durable queue, SQLite, scheduler, watchdog | Closed task catalog, deny-default, negative tests, crash and degraded recovery |
| M02 | Model gateway, Ollama, llama.cpp, API adapters | Offline and privacy tests, budget/refusal handling |
| M02A | Official AI account-auth adapters: SIWC/Codex, Antigravity, Claude native integration feasibility | Current terms, isolation, login/revoke/expiry; unsupported stays disabled |
| M03 | Skill registry and sandbox | Malicious skill quarantine, pinned provenance, permission denial |
| M04 | Connection Manager and Cloudflare | Scoped auth, Wrangler/API read-only fixtures, coverage gaps |
| M05 | Firebase/gcloud | Scoped auth, logging, IAM/rules drift, emulator tests |
| M06 | GitHub/local scanners | Authorized assets, deduplication, evidence, no secret exposure |
| M07 | Incident triage, evidence validation, bounded defensive validation in isolated staging | False positive, missing data, stop-on-finding latch and cancellation tests |
| M08 | Dashboard and alerts | Authenticated loopback UI, alert delivery/degraded status |
| M09 | Defensive fix drafts, regression tests and owner-approved retest; protective writes deferred | Remediation evidence, fresh retest approval, stop on recurrence; independent review before any protective write |
| M10 | Security hardening | Adversarial tests, supply chain audit, independent review |
| M11 | Release acceptance | 24/72/168h endurance, signed artifacts, SBOM, platform tests |

CI: least-privilege read permissions; no production credentials, untrusted PR jobs isolated, pin action SHAs. Public release requires secret scan, dependency and license checks, disclosure process and verified artifacts. Initial license proposed Apache-2.0, owner decision pending. 

[Defensive harness](DEFENSIVE_HARNESS.md) acceptance is a blocking prerequisite for enabling any connector/provider. No production or unapproved active testing, generic assistant or model-owned tools; negative tests are mandatory in every milestone.
