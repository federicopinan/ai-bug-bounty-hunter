---
name: recon-scope-triage
description: "Trigger: triaging a supplied recon or ASM dataset before testing. Separate ownership evidence from brand collisions and assess likely soft-404s without granting scope."
---

## Activation Contract

Use on a supplied asset inventory, especially when the brand is a common word or claimed critical counts seem implausible. Produce a reviewed ownership and scope classification, quarantined leads, and documented uncertainty. An ownership signal is not authorization to test; program scope and restrictions still govern.

## Hard Rules

- Work only on assets and techniques explicitly authorized by the engagement or program.
- Do not exfiltrate or extract data, use third-party callbacks, or contact external services.
- Do not capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive or state-changing actions without explicit permission; never plant files or create accounts.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data or uncertain scope.
- Do not install tools, use third-party services, or pivot to other hosts.

## Ownership-first triage

1. Establish the canonical domain and asset set from the program and verified ownership records.
2. Check each candidate against positive ownership evidence and the actual scope rules independently.
3. Quarantine unknown or conflicting candidates; never test them merely because their names match.
4. Record evidence, source, review decision, exclusions, and unresolved ownership without storing sensitive data.
5. Recalculate counts for owned and in-scope assets, distinguishing unverified leads from confirmed findings.

## Collision controls

- Repositories: compare the publisher with the verified organization and correlate with known domains; a matching repository name alone is not proof.
- Cloud buckets: names are global. A plausible name or related subdomain is insufficient; use already available ownership metadata, without opening unrelated content.
- Mobile applications: compare publisher, reverse-DNS package and known API associations against independently verified records.
- Breach and combo datasets: do not inspect or collect credentials or personal data. A brand substring or similar domain does not establish ownership.
- Typosquats are brand-protection leads, not automatically offensive scope. Quarantine unrelated same-named organizations.
- Forum or paste mentions are unverified leads; a keyword hit or scanner ownership label is not an ownership determination.

## Soft-404 control

For an authorized, non-sensitive read-only check, compare a suspected exposure with a synthetic nonexistent path on the same in-scope host. Compare status, content type, body length and relevant content; a shared catch-all response is not proof of exposure. Different responses alone do not prove sensitive content or impact. Stop rather than retrieve secrets; record a sanitized signature and the control when permitted.

## Review record

- Record the source and original claimed classification alongside the reviewer decision.
- Separate confirmed ownership, program authorization and finding validity into distinct decisions.
- Record the reason for quarantine without copying personal information or credentials.
- Compare original and reviewed severity counts; retain unknowns rather than silently discarding them.
- Treat a noisy feed as a potential process observation, not automatically a vulnerability or a fixed severity.
- A verified publisher, package identifier or domain association is supporting evidence, not a substitute for current scope.

## Validation

Check the asset against the program folder and `tools/scripts/scope-guard.py` before any permitted interaction. Keep sanitized evidence and control comparisons under the program folder; use `build-report.py` for reproducible, substantiated findings. Document counts and limitations without presenting a noisy feed or unverified exposure as a confirmed vulnerability.
