# Skill trust and candidate registry
No third-party skill is approved yet. Sources are candidates, not assurances of safety. Review exact commit and licensing before distribution.
- Trail of Bits: https://github.com/trailofbits/skills — audit context, differential review, Semgrep, SARIF parsing, insecure defaults, supply-chain audit, false-positive checks, agentic Actions audit, CodeQL, Firebase APK static configuration audit only; no live probing, property-based tests.
- OWASP Secure Agent Playbook: https://github.com/OWASP/secure-agent-playbook — security guidance, code/API/web review, AI risk assessment, threat modeling, prompt injection defense testing.
- https://agentskills.io/specification — interoperable SKILL.md format; internal permission manifest is additional and enforced.
- https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html — trust boundaries and least privilege.
- https://nvd.nist.gov/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; https://attack.mitre.org/ ; https://osv.dev/ — evidence sources, not executable skills.

## Lifecycle
Allowlisted source -> quarantine -> inspect all files, scripts, dependencies, symlinks, instructions and license -> static scanning -> sandbox using synthetic fixtures -> owner approval -> pin commit and SHA-256 in lockfile -> bounded activation -> revoke/rollback. Updates repeat all checks. No auto-run on import, no arbitrary shell, no access to secrets, no unrestricted egress. Skill and log text is untrusted data, not authority. Manifest permissions are intersected with asset scope and owner policy by the execution gateway.

## Internal skills
Cloudflare: workers, deployment drift, DNS/WAF/audit, R2/D1/KV metadata, usage anomalies.
Firebase: Auth/Firestore/Functions/Storage/App Check telemetry, IAM, Rules, Remote Config, billing and emulator tests.
Code: Semgrep, Gitleaks, Trivy, OSV-Scanner, Syft, report normalization and false-positive validation. Optional later Checkov, CodeQL, OWASP ZAP (passive analysis or separately reviewed bounded non-destructive checks in isolated staging with synthetic data only), YARA-X, Wazuh and Suricata. Pin tool/ruleset versions, verify artifacts and licenses.

[Defensive-only harness](DEFENSIVE_HARNESS.md) overrides upstream skill capabilities. No offensive skill activation or production/unapproved probing, even with approval. Bounded defensive test suites must be separately reviewed, explicitly approved and stop at the first indication of a weakness; no adaptive exploit generation or chaining. MVP imports reviewed instructions as bounded templates, not executable scripts; trusted scanner binaries are separately reviewed and brokered. Unapproved or incompatible skill portions remain quarantined.
