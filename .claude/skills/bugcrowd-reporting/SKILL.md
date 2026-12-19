---
name: bugcrowd-reporting
description: "Trigger: preparing a substantiated Bugcrowd report. Choose an accurate VRT category, explain severity and scope, and preserve sanitized evidence."
---

## Activation Contract

Use after validation when preparing a Bugcrowd submission or answering a triage question. Produce an accurate report and, where appropriate, a justified severity request. Do not submit, contact services, or expand testing automatically.

## Hard Rules

- Only assets and techniques authorized by the engagement or program are in scope.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service, destructive or state-changing actions without explicit permission; never plant files or create accounts.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data or uncertain authorization.
- No installation, third-party services, or pivoting to other hosts.

## VRT and severity

- Search current VRT choices by vulnerability class, exposed data category, bypassed control and endpoint type, then a generic parent.
- Choose the most specific accurate category, not an inaccurate higher-severity category. Explain a generic fallback in a mapping note.
- VRT defaults and program priorities change: consult the current program form and rubric, not a fixed historical priority.
- Where supported, request a different technical severity only when the demonstrated impact and program rules justify it.
- Put a concise severity request near the start: selected VRT and default, requested priority, proven impact and relevant program focus area.
- Separate standalone impact from chain impact; do not claim an unproven account takeover or other escalation.

## Scope and evidence

- Quote the relevant scope or exclusion clause accurately and explain why the demonstrated issue qualifies; never use a rebuttal to override an exclusion.
- If a control bypass rather than incidental debug output is the issue, show the actual control and evidence; schema disclosure alone is not proof of authorization bypass.
- Distinguish low-risk enumeration from substantiated sensitive impact without collecting other users' data.
- If an end-to-end claim cannot be safely demonstrated, state the limit rather than presenting it as confirmed.
- For QA-only testing, identify the QA asset, test account and program restrictions. Do not claim production is affected without evidence.
- Follow the program's report grouping rules. Cross-reference relevant existing submission IDs and explain each primitive, its independent impact, and the evidence for any chain.
- Preserve confidentiality and sanitize screenshots and exchanges; rotate the operator's own exposed test session if appropriate. Stop and contact the program if a test account is locked.

## Triage communication

- Explain the difference between the observed behavior and the program's expected control.
- Quote only the relevant policy language, including qualifiers, and leave unresolved interpretations to the program.
- For an approximate VRT choice, state why the category fits and where it falls short.
- Identify whether the severity request concerns the standalone finding or a demonstrated chain.
- If linked reports exist, name each report ID and the dependency without duplicating unsupported claims.
- Explain when separate reports address independent fixes, subject to the program's actual grouping rules.
- Record any residual test-account state honestly; do not assume that restoration removes all effects.
- Do not disclose a report publicly without the program's authorization.

## Validation

Verify scope in the program folder using `tools/scripts/scope-guard.py`; retain sanitized evidence under the program folder and prepare the report with `build-report.py`. Include title, summary, exact reproduction steps, observed versus expected behavior, impact, mitigation and relevant evidence. Report uncertainty and avoid submitting theoretical outcomes as established facts.
