---
name: offensive-osint
description: "Trigger: review authorized reconnaissance artifacts. Classify offline signals and evidence without network activity."
---

## Activation Contract

Analyze supplied recon artifacts for authorized assets and techniques.
Produce tentative leads, confidence and evidence gaps rather than an active reconnaissance plan.
Do not connect to any network, validate credentials, or collect personal information.

## Hard Rules

- Restrict work to assets and techniques covered by the engagement or program.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service or destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop if scope or safety is unclear.
- Do not install tools, contact third-party services, or pivot to other hosts.

## Evidence and confidence

- Record source, UTC capture time, asset, relevant observation and limitations.
- Preserve provenance and integrity hashes when available; redact secrets and personal data.
- Tentative means indirect or single-source inference; firm means directly observed.
- Confirmed requires reproducible, attributable evidence of the specific claimed condition.
- Independent corroboration can increase confidence but does not prove ownership or impact.
- Vendor banners, certificate names and search snippets may be stale or misleading.
- Separate asset ownership, technical observation, exploitability and severity.

## Review supplied artifacts

- Compare supplied DNS and certificate names with the authorized asset inventory.
- Review captured endpoint paths for admin, internal, debug, upload and configuration hints.
- Inspect supplied API schemas for sensitive operations and authorization boundaries.
- Treat GraphQL introspection and documentation exposure as context, not automatic impact.
- Review captured CORS headers together: reflected origin and credentials warrant scrutiny.
- Wildcard CORS alone does not establish access to sensitive authenticated data.
- Identify stack traces and schema errors without retrieving additional application data.
- Note cloud, CI/CD, container and documentation exposure signals as leads only.
- For existing identity metadata, distinguish tenant existence from anonymous access.
- Review supplied SPF, DKIM and DMARC records in context; policy alone does not prove spoofing.
- For mobile ownership, compare package namespace, publisher and authorized inventory.
- Review supplied product versions against supplied advisories; versions can be misleading.
- Classify potential secrets without copying, testing, replaying or storing their values.
- Refer exposed credential indicators to the owner for rotation; do not validate them.

## Prioritize and report

- Prioritize by program scope, observed exposure, impact and confidence, not a score alone.
- Distinguish a possible condition from verified access or demonstrated consequences.
- Record alternate explanations, missing context and whether evidence is stale.
- Do not infer severity from endpoint keywords, missing headers or a version match alone.
- Do not open referenced third-party services or perform live probes from this workspace.

## Validation

Check assets and techniques against program scope with `tools/scripts/scope-guard.py`.
Preserve minimum necessary, redacted evidence under the program folder.
Document provenance and a reproducible observation without exposing sensitive values.
Treat unverified conditions as leads; use `tools/scripts/build-report.py` for confirmed findings.
