---
name: hunt-ssrf
description: "Trigger: Server-side request forgery control review (SSRF, CWE-918). Use scoped controlled tests and evidence to assess the finding."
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

- Review URL previews, media imports, webhooks, renderers and integrations that make server-side requests.
- Trace URL data through parsing, destination policy, DNS resolution, redirects and the outbound request client.
- Record which component makes outbound requests and whether the route exposes a response.

## Authorized Test Procedure

- Inventory URL-bearing fields on scoped preview, import, image and rendering endpoints; capture a normal request and response.
- Inspect allowed schemes, parsing, DNS resolution and redirect validation in available source or authorized local synthetic fixtures.
- Use a known synthetic resource already within the same authorized asset only if the engagement permits that test; compare its distinctive marker with a negative control.
- An echoed URL, status difference, delay or parser error alone does not prove a server-side request.
- Separate a verified server-side request from response visibility and from access to an unauthorized network; do not infer either.
- Do not contact third-party receivers, internal services, metadata endpoints or unrelated hosts, and do not scan ports or redirect across hosts.
- If no in-band synthetic proof or permitted trace exists, record the blind hypothesis as unconfirmed.

## Control Checks

- Check that permitted origins and schemes are explicitly bounded and parser decisions match outbound behavior.
- Verify destination checks cover resolved addresses and redirects and are reinforced by egress policy.
- Identify sensitive network ranges categorically without targeting any addresses or services.

## False Positives

- An echoed URL, ambiguous error or timeout is not proof of an outbound request.
- A browser request and a server-side fetch are different evidence.
- Evidence of a fetch alone does not establish response visibility or access to restricted networks.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Cite source and client configuration; use existing sanitized synthetic traces to identify the initiating component.
   - Distinguish unobserved, outbound-only and response-visible behavior without claiming a network boundary was crossed.
   - Do not issue callbacks, fetch internal endpoints, try redirect bypasses, or test address encodings.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Use a fixed destination policy, validate connection endpoints consistently and restrict egress at the workload boundary.
- Use synthetic resolver and transport doubles to check rejected destinations and redirects in local application tests.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
