---
name: triage-validation
description: "Trigger: evaluating a suspected finding before reporting. Apply scope, reproducibility, impact and false-positive controls without unsafe escalation."
---

## Activation Contract

Use for each suspected finding before drafting a report. Produce a substantiated finding, a bounded lead, or a documented rejection; rejecting one finding does not terminate the engagement. Do not expand authorization or perform unsafe proof.

## Hard Rules

- Only assets and techniques explicitly authorized by the program or engagement are in scope.
- No exfiltration, data extraction or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service, destructive or state-changing actions without explicit permission; never plant files or create accounts.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data or uncertain scope.
- No installation, third-party services or pivoting to other hosts.

## Seven-question gate

1. Is there a reproducible request, observed response and concrete result, with setup and prerequisites recorded?
2. Does the program accept this issue and impact, without an applicable exclusion?
3. Is the root cause on an explicitly in-scope asset and environment?
4. Are the access and interaction prerequisites realistic and accurately stated?
5. Is it already known, disclosed, documented as intended, or a duplicate? Record the limits of the check.
6. Does the evidence establish the claimed impact rather than just a primitive or status code?
7. Is the finding excluded or commonly considered informational without demonstrated impact?

Stop a finding that fails scope or policy. If proof is incomplete, preserve it as an unconfirmed lead or reduce the claim to what the evidence supports; never escalate unsafely to satisfy a gate.

## Controls against false positives

- Compare a suspected reflection to a baseline using a unique synthetic marker; a URL echo or preexisting word is not proof of injection.
- Compare response bodies as well as status codes: a changed status with identical content may be a catch-all or edge behavior.
- A blocked extension or input may reflect a general server policy rather than a file-existence oracle.
- A malformed request can fail a parser before authentication. Compare with a well-formed minimal request, only if authorized and non-state-changing; a validation error alone does not establish an auth bypass.
- Timing differences require repeated interleaved controls and consideration of jitter; a single sample proves little.
- No external callback is permitted: an otherwise blind finding without safe observable proof stays unconfirmed.
- Missing headers, introspection, version banners, self-XSS and redirects alone may be informational or excluded; consult the actual program rules.

## Pre-submission and severity gates

- Reality: scope, reproducibility from a fresh state and sanitized evidence.
- Impact: explain exactly what the actor can do and the relevant security boundary.
- Deduplication: review already available program disclosures, documentation and known-issue records.
- Report quality: specific title, reproduction, expected versus actual, evidence, severity and remediation.
- Before claiming High or Critical, identify every chain dependency and remaining control; apply the gate to the claimed outcome, not merely an intermediate primitive.
- Repeat a safe reproduction when possible; never claim a full chain where only a component was observed.
- If evidence disproves a finding, record the original signal, disproof, reason for the false positive and date; correct any submitted claim through the program's process.

## Validation

Check the program folder and `tools/scripts/scope-guard.py` before any permitted interaction. Keep sanitized evidence and control results under the program folder and use `build-report.py` for findings supported by the evidence. A status code, inferred chain or scanner label alone is not confirmation.
