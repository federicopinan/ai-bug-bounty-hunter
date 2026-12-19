---
name: osint-methodology
description: "Trigger: organize supplied authorized OSINT evidence. Map assets and confidence offline without collection or probing."
---

## Activation Contract

Use this methodology to assess supplied artifacts for an authorized engagement.
Produce a scoped asset inventory, reasoned leads, confidence and evidence gaps.
Do not collect new information, contact services or probe targets from this workspace.

## Hard Rules

- Restrict work to assets and techniques covered by the engagement or program.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service or destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop if scope or safety is unclear.
- Do not install tools, contact third-party services, or pivot to other hosts.
- Do not use supplied credentials, collect personal data or evade defenses.

## Five-stage offline review

1. Seed: record the authorized organization, assets, exclusions and time window.
2. Expansion: identify candidates in supplied evidence; do not assume they are in scope.
3. Enrichment: relate supplied DNS, certificate, service and application observations.
4. Exposure: evaluate the observed condition, controls, preconditions and impact.
5. Reporting: prepare a reproducible, redacted finding or document an unverified lead.

## Asset graph and provenance

- Give each asset a typed key: domain, subdomain, IP, service, certificate, web app,
  endpoint, API specification, repository, cloud resource or mobile app.
- Keep domain and web application nodes distinct even when their labels match.
- Record typed relationships such as RESOLVES_TO, LISTED_IN_CERT, EXPOSES and DOCUMENTED_BY.
- Record sources, first and last observation times in UTC, and confidence per claim.
- Shared certificates, infrastructure or favicons do not establish ownership or authorization.
- Treat historical records as time-bound; absence from an archive does not prove absence.
- Review scope separately for every candidate and relationship before any further action.

## Confidence and triage

- Tentative: indirect, stale or single-source inference; identify alternatives.
- Firm: the specific condition is directly observed in attributable captured evidence.
- Confirmed: reproducible evidence supports the specific finding and its claimed impact.
- Independent sources help corroborate attribution, but a source count is not proof.
- Separate correlation, control, capability, intent and actor attribution.
- Prioritize exposed authentication, administrative, development and API surfaces by risk.
- A hostname, status code, GraphQL schema or product banner is not a finding by itself.
- Compare supplied CVE, EPSS and KEV snapshots with version, configuration and applicability.
- Advisory matches and scores prioritize review; they do not establish exploitability or severity.
- Apply the program's severity criteria and explicitly list unknowns and false positives.

## Review supplied technical material

- Classify endpoint method, path, documented authentication and observed response.
- Inspect supplied CORS headers, error traces, source-map references and API schemas.
- Review supplied mobile manifest attributes, deep links and app ownership evidence.
- Note cloud resource identifiers and access-control observations without listing contents.
- Record secret indicators without copying, validating, replaying or storing their values.
- Treat identity-provider metadata and tenant existence as context, not evidence of account access.
- Detect rate-limit, CAPTCHA, WAF or direct-contact signals in logs; stop and consult the lead.

## Other supplied evidence

- For transaction records, distinguish transfers from bridge mint/burn and aggregator paths.
- Record chain, asset, timestamps and finality; vendor wallet labels are hypotheses.
- For images and video, preserve originals and provenance; compare metadata, visual cues and timing.
- Treat metadata, shadows and landmarks as potentially altered or ambiguous.
- Document competing explanations in threat-actor analysis; shared indicators do not prove control.
- Avoid gathering person-level records, contact details or breach corpora.

## Validation

Check each asset and technique against program scope with `tools/scripts/scope-guard.py`.
Keep minimum necessary, redacted evidence under the program folder, preserving source and UTC time.
Where available record an integrity hash and capture context without altering the original.
State expected versus observed results, impact, limitations and concrete remediation.
Use `tools/scripts/build-report.py` for confirmed, reproducible findings; label others leads.
