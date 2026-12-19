---
name: okta-attack
description: "Trigger: review authorized Okta identity configuration or evidence. Analyze supplied identity controls offline without live authentication or enumeration."
---

## Activation Contract

Use for an in-scope Okta tenant and supplied identity configuration or logs.
Review identity trust boundaries and controls offline.
Produce candidate risks and remediation, not an authentication or phishing test.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never spray passwords, replay tokens, trigger MFA prompts, plant files or create accounts.

## Tenant and trust mapping

- Review supplied tenant identifiers, application mappings and owner-confirmed scope.
- Distinguish production and preview tenants without assuming preview is weak.
- Review inbound federation, account linking and third-party administrative access.
- Trace each trust to its intended owner, relying application and documented policy.
- A certificate name or redirect alone does not establish ownership or authorization.
- Record missing metadata and whether tenant configuration is current.

## Authentication controls

- Review supplied factor enrollment and enforcement policy by user and application.
- Compare phishing-resistant WebAuthn with fallback factors and recovery controls.
- Review push approval safeguards and help-desk identity verification procedures.
- Do not send push challenges or test social engineering.
- Authentication error `E0000004` does not reliably distinguish unknown users from bad passwords.
- `E0000119` or a lockout signal requires context; do not infer its cause alone.
- Rate-limit responses and timing differences are not proof of user existence.
- Inspect supplied sign-in logs for unusual resets, factor changes and administrative events.

## Federation and session controls

- Review OIDC redirect URI allowlists for exact intended destinations.
- Review SAML signing, audience and recipient validation in actual app configuration.
- A single metadata flag does not demonstrate a signature-validation bypass.
- Review session lifetime, device protections and privileged-session controls.
- Treat HAR files and support artifacts as potentially sensitive; never replay session material.
- Consider CVE-2024-10327 and other advisories only against verified product versions.
- Compare advisory prerequisites and patch status; a version match is not exploit proof.

## Controls and validation

- Recommend phishing-resistant MFA, constrained federation and verified help-desk resets.
- Limit privileged access and monitor tenant, factor and federation changes.
- Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
- Preserve only minimal redacted evidence under the program folder.
- Use `build-report.py` when reproducible authorized evidence supports the impact.
- Distinguish policy observations, possible risks and confirmed behavior in the report.
