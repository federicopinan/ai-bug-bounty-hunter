---
name: m365-entra-attack
description: "Trigger: review authorized Microsoft 365 or Entra identity evidence. Analyze supplied policy and sign-in signals offline without authentication attempts."
---

## Activation Contract

Use for an in-scope Microsoft 365 or Entra identity assessment.
Review provided tenant configuration and redacted sign-in evidence offline.
Produce candidate control gaps and limitations without user enumeration or authentication.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Do not spray passwords, replay credentials, create accounts or capture session cookies.

## Tenant and policy context

- Map supplied domains to tenants only when the owner confirms the association.
- Distinguish managed and federated authentication and the relevant identity provider.
- Review Conditional Access coverage by user, application, resource and exception.
- Examine MFA requirements, device requirements and legacy authentication policy.
- Check service and emergency account exceptions against documented business needs.
- Review policy precedence and enforcement mode; configuration alone may be incomplete.
- A discovered tenant or domain does not establish scope or permission to test it.

## Sign-in evidence

- Interpret provided AADSTS codes in the context of the complete sign-in event.
- `AADSTS50053` can reflect lockout or risk-based blocking; do not infer its cause alone.
- `AADSTS53003` indicates a Conditional Access block; it is not proof of token issuance.
- `AADSTS50076` and `AADSTS50079` indicate additional authentication requirements.
- Avoid asserting password validity or account existence solely from an error code.
- In supplied OAuth JSON, a nested `claims.access_token` challenge is not an issued token.
- An issued-token claim requires actual authorized evidence, not a substring match.
- Do not retain tokens, passwords, account lists or raw sensitive sign-in payloads.
- OneDrive response differences may reflect provisioning, licensing or other conditions.
- A missing personal site does not prove a user is absent or exempt from MFA.

## Controls and incident signals

- Recommend MFA, Conditional Access coverage and disabling unnecessary legacy protocols.
- Minimize exceptions and monitor sign-in failures, risk events and policy changes.
- Ask the owner to correlate unusual lockout patterns with authoritative sign-in logs.
- Do not attribute a lockout to an external actor without corroborating evidence.
- Recommend owner-led credential reset when exposure is established.
- Capture timestamps, policy scope and sanitized outcome rather than identity secrets.
- Treat differences in tenant configuration and incomplete logs as coverage limits.

## Validation

Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
Keep minimum redacted evidence under the program folder; stop if sensitive data appears.
Use `build-report.py` only when evidence supports the finding and its stated impact.
