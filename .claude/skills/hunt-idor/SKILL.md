---
name: hunt-idor
description: "Trigger: Object-level authorization review (IDOR, BOLA, CWE-639). Use scoped, controlled tests and evidence to confirm findings."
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

- Review detail, download, export, history and nested-resource handlers that take an object identifier.
- Trace identifiers carried in route parameters, body fields and GraphQL node or relationship resolvers.
- Include list, bulk and asynchronous read paths; each returned record needs its own tenant boundary.

## Authorized Test Procedure

1. Identify an in-scope object endpoint such as `/api/v1/users/{id}/`, `/reports/{uuid}/`, `/invoices/download?id=`, or a GraphQL object query.
2. Establish two operator-controlled accounts A and B with the same role; use only synthetic objects belonging to those accounts.
3. Record A's normal request for A's object and B's normal request for B's object.
4. Change only the object identifier in B's request to A's identifier, retaining B's session and the original HTTP method.
5. Compare the owner control, non-owner control and modified response. The expected unauthorized response is typically 403 or 404; confirm the actual policy first.
6. If B receives A's synthetic marker, stop and retain only the minimum sanitized response necessary to prove the access-control failure.
7. Repeat for an explicitly authorized second tenant or related read-only endpoint only when necessary to identify the affected boundary.
8. Map identifiers in route, query, JSON body and GraphQL variables; opaque UUIDs are not authorization checks.
9. Do not enumerate arbitrary IDs or access real user records. Test changes to synthetic objects only with explicit permission.

Example request shape: `GET /reports/OBJECT_A` with `Cookie: SESSION_B`; compare with the same request using `SESSION_A`.
A status of 200 alone is insufficient: an empty or deliberately public response is not proof.

## Control Checks

- Check that ownership and tenant membership are derived from the authenticated principal, not client-supplied identifiers.
- Verify the scoped lookup or policy is applied consistently across list, detail, nested and download paths.
- Review revocation and soft-delete rules wherever previously issued links or cached records remain valid.

## False Positives

- Opaque identifiers reduce guessability but do not establish authorization.
- Equal HTTP statuses or a deliberately public fixture do not show unauthorized disclosure.
- An object owner and a tenant administrator may have different rights under the same route policy.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Record the identifier-to-resource and principal-to-policy code paths with a line reference for each.
   - Compare existing owner and non-owner controls only if collected from designated test accounts and synthetic objects.
   - Distinguish a missing object check from missing function-level authorization or a deliberately public object.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Constrain data-access queries by authenticated tenant and object permissions, then enforce policy on each returned object.
- Add owner, unrelated-user and cross-tenant expected-denial cases using synthetic fixtures in the application test suite.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
