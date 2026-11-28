# MAX Cybersecurity Agent

Local-first, provider-neutral defensive security operations agent for authorized assets. Designed for continuous monitoring of Cloudflare, Firebase, GitHub and local systems.

**Status: M00 planning; not operational, not audited, no production access.**

## Goals
- 24/7 deterministic monitoring independent of AI availability.
- Cloudflare Wrangler + API; Firebase CLI + gcloud + monitoring APIs.
- Local Ollama and llama.cpp; optional API providers and official account-auth integrations where permitted.
- Reviewed and pinned security skills; evidence-backed findings, least privilege and owner-controlled mitigation.
- Windows, Linux and macOS; local data and credentials; no mandatory hosted backend.

## Agent prototype
The runnable agent, harness and CI live in [`maxsec-agent/`](maxsec-agent/README.md).

## Documentation
- [Product requirements](docs/PRD.md)
- [Roadmap](docs/ROADMAP.md)
- [Authentication design](docs/AUTH.md)
- [Skill trust and sources](docs/SKILLS.md)
- [Security policy](SECURITY.md)
- [Mandatory defensive-only harness](docs/DEFENSIVE_HARNESS.md)

No production credentials, real incident evidence, or private configuration belong in this public repository. No offensive or general-purpose mode. Bounded defensive testing is restricted to approved isolated staging/emulators with synthetic fixtures, stopping at the first indication of a weakness; production monitoring is read-only. Focus: remediation and verified regression tests. No provider restrictions may be bypassed.

License: pending owner approval (Apache-2.0 proposed). Third-party components retain their own terms.
