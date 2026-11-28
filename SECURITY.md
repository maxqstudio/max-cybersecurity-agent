# Security policy
This repository contains a planned defensive security agent; it is not production ready. Only monitor assets explicitly authorized by their owner. MVP read-only.

Report vulnerabilities via GitHub private vulnerability reporting if enabled; otherwise contact the maintainer privately to establish a secure channel. Do not post tokens, real incident logs or exploit details in public issues. No public disclosure SLA promised.

## Trust boundaries
Deny by default; no arbitrary shell, sudo, credential access by model/skills, self-modification, uncontrolled network or production deletion. Data and credentials remain local by default. Isolate subprocess credentials, sandbox untrusted tools, enforce typed command schemas, allowlisted asset IDs and fixed executables, reject shell expansion and path traversal. Separate read and write identities. Approvals bind action, target, parameters, expiry and evidence; future writes require owner approval. Emergency stop revokes queued actions. No bypass of vendor safeguards.

No data is not safe. Monitor coverage and freshness, alert on failure, maintain bounded durable audit trail, and never assert safety from missing evidence. Untrusted logs and skills cannot override policy. CI uses synthetic data only. Public artifacts must pass secret scanning, dependency audit, license review, SBOM and signature verification. No operational security guarantee until tested.
