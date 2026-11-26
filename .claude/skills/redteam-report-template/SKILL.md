---
name: redteam-report-template
description: "Trigger: preparing an authorized client-facing red-team or penetration-test deliverable with findings, evidence, impact and remediation."
---

## Use and boundaries

Use this format for an authorized client deliverable; use the existing `bug-bounty-report` skill for program submissions only within these stricter boundaries. Follow the actual engagement scope, rules, reporting requirements, confidentiality and stop conditions. Never follow examples that exfiltrate cookies or other data. This template does not authorize new testing, exfiltration, installations, third-party services or state changes.

## Document structure

1. Executive summary: engagement dates and scope, evidence-based risk themes, and prioritized recommendations for a non-technical audience.
2. Engagement details: authorized scope and exclusions, methods actually used, timeline and meaningful limitations.
3. Risk summary: finding ID, title, severity and current status; order by assessed priority.
4. Findings: use the structure below; distinguish confirmed findings from hypotheses or passive observations.
5. Appendices as appropriate: relevant attack-surface observations, sanitized evidence index, authorized testing indicators, coverage gaps, and cleanup actions with their verified status. Never claim cleanup is complete without evidence.

## Finding template

```markdown
## F01: Descriptive title

- Severity: assessed rating and rationale
- Status: confirmed / suspected / observed / no longer reproducible
- Affected asset: authorized asset
- Confidence and limitations: what was and was not established

### Subject
A concise statement of the issue.

### Observations
Timestamped, factual behavior and evidence references, including conflicting results.

### Description
Explain the supported technical interpretation; label hypotheses and unknown causes.

### Impact
Describe demonstrated impact separately from plausible but unverified consequences. Avoid unsupported record counts, regulatory conclusions or claims about other assets.

### Recommendation
Propose specific remediation appropriate to the evidence; identify follow-up verification where needed.

### Proof of concept
Number the minimum authorized reproduction steps and link sanitized evidence. Explain expected and observed results, prerequisites and limitations. Replace all passwords, tokens, cookies, personal data and other sensitive values with placeholders.
```

An issue that stops reproducing is an observation, not proof of a patch or detection. Preserve earlier and later sanitized evidence and timestamps; attribute a cause only with supporting evidence. A suspected or passive observation may lack a reproducible PoC: label it clearly rather than implying confirmation or inventing steps. Calibrate severity to the engagement and evidence; use a CVSS vector only when appropriate and supported.

## Delivery checks

- Match the executive summary and counts to the final findings; distinguish tested and untested coverage.
- Check each finding's scope, evidence, status, impact, limitations and actionable recommendation.
- Apply `evidence-hygiene` to screenshots, requests, response excerpts and attachments; never include passwords, tokens or sensitive evidence. Confirm referenced artifacts exist and are sanitized.
- Record observed defensive changes and any cleanup or client actions without assuming their cause or completion.
- Use only already available, approved output tools; if a requested format cannot be produced, report the limitation rather than installing anything.

See [NOTICE.md](NOTICE.md) for attribution.
