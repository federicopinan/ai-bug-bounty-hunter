---
name: hunt-auth-bypass
description: "Trigger: Authentication and function-level access-control review (CWE-287 and CWE-862). Use scoped controlled tests and evidence to assess the finding."
---

## Activation Contract

Use this skill for authorized, scoped testing and review of this vulnerability class. Produce a reproducible finding or an evidence gap with sanitized evidence and remediation. Stop at minimum proof and never exceed engagement rules.

## Hard Rules

- Review only artifacts and techniques covered by the engagement or program. Stop when scope or evidence provenance is unclear.
- Do not exfiltrate or extract data, initiate callbacks, or contact third-party services.
- Do not capture or replay credentials outside the operator's own designated test accounts; sanitize evidence.
- Do not perform denial-of-service or destructive actions; state changes require explicit permission and must remain minimal.
- Use only synthetic markers in illustrative evidence. Retain the minimum necessary facts and stop on unexpected data or an operator stop instruction.
- Do not install tooling, contact external infrastructure or pivot to other hosts.

## Review Entry Points

- Review protected handlers, identity callbacks, legacy authentication adapters and proxy route declarations.
- Compare application and gateway policy for each route, including non-browser clients and background APIs.
- Identify principal kinds, session lifecycle, and the role-to-action boundary.

## Authorized Test Procedure

- Map scoped login, API, SSO and legacy endpoints such as `/xmlrpc.php` and compare the applicable authentication policies.
- Compare anonymous, low-privilege and authorized requests using only the operator's own accounts and synthetic resources.
- A legacy endpoint accepting a test account may be a lead; establish whether it violates a documented SSO or MFA requirement.
- Review SAML signature, issuer, audience, expiry and assertion binding, and JWT issuer, audience and algorithm checks.
- Inspect whether a lower-privilege test session reaches a protected read-only function; 200 on a public endpoint is not proof.
- Do not guess passwords, spray credentials, harvest tokens, access third-party accounts or change roles.
- Record baseline, principal, protected action and response; distinguish authentication from object-level authorization.

## Control Checks

- Verify token signature, issuer, audience, expiry and intended token type before claims become a principal.
- Check that disabled or missing authentication fails closed and authorization is enforced after authentication.
- Review forwarding-header trust, client-only versus user identity, session rotation and revocation.

## False Positives

- A public health or discovery route is not a bypass merely because it returns success anonymously.
- A successful login response or redirect does not establish access to a protected operation.
- A policy requiring any authorized caller is not equivalent to requiring a user with the specific role.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Cite the identity validation and authorization checks and show how they cover the affected handler.
   - Use approved role and anonymous controls; use credentials only from the operator’s own test accounts.
   - Report authentication failures, function-level access failures and object-authorization gaps separately.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Centralize fail-closed identity validation and enforce explicit user/client and role requirements at the handler boundary.
- Add expected-denial tests for anonymous, wrong audience, wrong principal kind and insufficient role where applicable.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
