---
name: hunt-xss
description: "Trigger: Cross-site scripting review (reflected, stored and DOM XSS, CWE-79). Use scoped, controlled tests and evidence to confirm findings."
---

## Activation Contract

Use this skill for authorized, scoped testing and review of this vulnerability class. Produce a reproducible finding or an evidence gap with confidence, sanitized evidence and remediation. Stop at minimum proof and never exceed the engagement rules.

## Hard Rules

- Review only artifacts and techniques covered by the engagement or program. Stop when scope or evidence provenance is unclear.
- Do not exfiltrate or extract data, initiate callbacks, or contact third-party services.
- Do not capture or replay credentials outside the operator's own designated test accounts; sanitize evidence.
- Do not perform denial-of-service or destructive actions; state changes require explicit permission and must remain minimal.
- Use only synthetic markers in illustrative evidence. Retain the minimum necessary facts and stop on unexpected data or an operator stop instruction.
- Do not install tooling, contact external infrastructure or pivot to other hosts.

## Review Entry Points

- Review request-driven response text, rendered stored content and client-side input reaching the DOM.
- Inspect template output, raw HTML directives, rich text and URL construction around rendering boundaries.
- Check message handlers and delayed renderers where input can reach a different viewer.

## Authorized Test Procedure

1. Find a permitted reflected or DOM input and submit a unique synthetic marker first.
2. Record whether the marker lands in HTML text, an attribute, a URL, or script context.
3. Where allowed, use a harmless marker such as `<script>alert(91234)</script>` and observe it only in the operator's own browser session.
4. In an attribute context, a context-appropriate event handler carrying the same numeric marker may be appropriate; do not send credentials, cookies or data anywhere.
5. Confirm actual browser execution. Literal reflection alone is not execution; `&lt;script&gt;` is escaped text and URL-encoded quotes inside an HTML attribute are not automatically decoded into markup.
6. Compare the response and rendered DOM against the marker-free baseline; use a distinct marker to avoid confusing the result with page examples.
7. For stored inputs, use only a synthetic object and an operator-controlled viewer, and only with explicit permission for the state change.
8. Do not plant blind payloads for other viewers or use external callback services.
9. Record the URL, field, output context, exact sanitized request, browser observation and any CSP restrictions.

A blocked request, a server error or raw reflected markup without browser execution is not a confirmed XSS.
Stop once the marker executes; do not pursue session theft or impact on other users.

## Control Checks

- Identify the actual output context: HTML text, attribute, URL or script; encoding is context-dependent.
- Check whether the framework's default escaping is bypassed, a sanitizer is used, or a text-only DOM operation is available.
- Review CSP as defense in depth and verify it does not substitute for context-appropriate output handling.

## False Positives

- Reflection or DOM text insertion alone does not establish script execution.
- Encoded or sanitized content may be inert even when the original value appears in a log or response.
- A stored value that is never rendered in the claimed context is not proof of stored XSS.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Record the data flow from source to output context and identify the actual encoding or sanitization boundary.
   - Use only authorized synthetic artifacts and operator-controlled viewers; label unobserved rendering unverified.
   - Distinguish reflected, stored and DOM variants and state separately whether runtime behavior was observed.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Use text-only DOM APIs or context-appropriate framework escaping; sanitize explicitly where HTML is required.
- Add rendering assertions around the affected context and restrict source origins in message-handling code.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
