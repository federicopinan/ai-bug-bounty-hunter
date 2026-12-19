---
name: report-writing
description: "Trigger: writing a validated bug bounty finding. Prepare an impact-first, reproducible report with sanitized evidence and severity grounded in demonstrated facts."
---

## Activation Contract

Use after a finding has been validated and its program rules checked. Produce a concise draft appropriate to the platform; do not submit it or perform additional testing. Distinguish demonstrated facts, assumptions and unknown impact.

## Hard Rules

- Only assets and techniques authorized by the engagement or program are in scope.
- No exfiltration, data extraction or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service, destructive or state-changing actions without explicit permission; never plant files or create accounts.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data or uncertain authorization.
- No tool installation, third-party services or pivots to other hosts.

## Report structure

- Title: vulnerability class, specific asset or feature, attacker role and demonstrated impact.
- Summary: describe the issue and actual result in plain language, including required privileges.
- Details: identify the affected method, endpoint or function, parameter and root cause where known.
- Setup: state the environment, date, relevant configuration and operator-owned test-account roles.
- Reproduction: provide numbered steps with a sanitized request and corresponding response or screenshot.
- Expected versus actual: explain the authorization or security boundary and observed difference.
- Impact: state what the evidence establishes, the affected scope and meaningful limitations; do not invent counts.
- Mitigation: recommend a specific server-side control or code change appropriate to the root cause.
- Supporting material: identify sanitized evidence and controls; omit secrets, tokens and real-user data.

## Platform considerations

- HackerOne: organize around summary, reproduction, impact, remediation and supporting materials.
- Bugcrowd: identify an accurate current VRT category and explain a requested severity if it differs from the default.
- Intigriti: lead with the specific impact and provide reproducible steps, evidence and remediation.
- Immunefi: identify the contract and function, explain the root cause and attach a permitted local proof; do not assert financial loss without evidence.
- Follow the actual program template and current policy over these general suggestions.

## Severity and wording

- Tie severity to the demonstrated privileges, interaction, reach and confidentiality, integrity and availability effects.
- If a program requests CVSS, identify its version and include a calculated vector and rationale; do not treat historical example scores as automatic.
- CVSS 3.1 includes attack vector, complexity, privileges, interaction, scope and impact metrics.
- CVSS 4.0 adds attack requirements and distinguishes vulnerable-system and subsequent-system impact; do not reuse a 3.1 vector.
- Avoid inflating a primitive into an unproven chain; state explicitly when the full impact cannot safely be demonstrated.
- Use short paragraphs, precise terminology and a professional tone. When responding to a downgrade, cite evidence and policy rather than asserting entitlement.

## Validation

Confirm scope against the program folder and `tools/scripts/scope-guard.py`. Store sanitized evidence in the program folder and use `build-report.py` to prepare the report. Before submission, check the endpoint and parameters, reproducibility from a fresh test state, expected and actual results, evidence redaction, justified severity and program-specific requirements.
