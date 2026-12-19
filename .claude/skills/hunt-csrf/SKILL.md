---
name: hunt-csrf
description: "Trigger: Cross-site request forgery control review (CSRF, CWE-352). Use scoped controlled tests and evidence to assess the finding."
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

- Review cookie-authenticated routes for changes to account, settings, integrations and roles.
- Check forms, API handlers and backend-for-frontend routes for consistent antiforgery enforcement.
- Trace middleware ordering, authentication mode and token checks on each state-changing handler.

## Authorized Test Procedure

- Inventory cookie-authenticated settings and other actions; record hidden `csrf_token`, `authenticity_token`, `_token`, or `csrfmiddlewaretoken` values without retaining secrets.
- With explicit permission for a reversible synthetic change on the operator's own account, compare the legitimate request with omission or empty token.
- Check whether a token from a separate operator-controlled session is rejected; do not reuse anyone else's session.
- Compare accepted form, multipart and `text/plain` requests to the endpoint's expected content type.
- Inspect `SameSite`, Origin and Referer handling. A raw client can spoof these headers, so its success alone does not prove browser delivery.
- Confirm the actual resulting synthetic state and browser eligibility before claiming CSRF; a 2xx response alone is insufficient.
- Do not link accounts, transfer funds, change credentials or perform irreversible operations.

## Control Checks

- Check that tokens bind to the applicable session and are validated server-side where required.
- Inspect cookie SameSite rules, accepted methods and content types, and Origin/Referer handling as separate controls.
- Review login and logout behavior, and verify that read-only methods remain read-only.

## False Positives

- Raw HTTP replay does not demonstrate that a browser can originate the equivalent request.
- A route using only a non-ambient authorization header has different CSRF preconditions from cookie authentication.
- The presence of a token field does not show enforcement; an application error does not show state was changed.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Explain whether a browser would attach cookies and whether the existing control covers the route.
   - Use authorized synthetic evidence and operator-controlled accounts to support any claim about state transitions.
   - Where browser reachability or state change is unverified, report a control gap rather than a demonstrated CSRF.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Enforce session-bound antiforgery checks, strict origin policy and suitable cookie attributes on state changes.
- Add expected-denial tests for missing or invalid antiforgery context and keep safe methods free of side effects.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
