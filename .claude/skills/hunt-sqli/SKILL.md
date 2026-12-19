---
name: hunt-sqli
description: "Trigger: SQL query-construction review (SQL injection, CWE-89). Use scoped, controlled tests and evidence to confirm findings."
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

- Review searches, filters, custom reports and exports that construct queries from user-visible fields.
- Trace values from route, header, form and JSON inputs and stored values reused in later queries.
- Inspect raw SQL escape hatches and dynamic identifiers, sort directions and filters.

## Authorized Test Procedure

1. Select a permitted search, filter or item endpoint and record a normal request and response.
2. Keep the original method and content type; vary one query, form, JSON, path, header or cookie value at a time.
3. Compare a single quote probe with a normal value; a database syntax error is a lead, not proof by itself.
4. If authorized, compare a bounded true/false pair such as `1' AND '1'='1` and `1' AND '1'='2`, adapted to the existing input context.
5. Repeat each control at the program's allowed rate and compare the same synthetic result, status and response body.
6. Where a reflected query result is available, a constant-only `UNION SELECT NULL` shape may help distinguish query composition from ordinary input handling; stop at minimum proof.
7. If column count prevents interpretation, do not infer that the endpoint is safe or enumerate database content.
8. Do not enumerate schemas, extract records or credentials, issue stacked queries, write files, invoke commands, or use time-delay or resource-intensive probes.
9. Capture sanitized baseline, true, false and error observations with timestamps and the exact field.

A stable controlled difference is evidence of a possible injection, not by itself proof of data access.
Unexpected sensitive data is a stop condition; do not retain it.

## Control Checks

- Check where SQL text is assembled and whether values are bound separately by the database driver.
- Require explicit mappings for identifiers or sort directions that cannot be passed as bound values.
- Review stored-procedure bodies and second-order use of previously saved text; an ORM or procedure name alone does not prove safety.

## False Positives

- A database error may be generic or originate in a separate validation path.
- Timing variation can reflect latency, retries or load and is not proof of query manipulation.
- Debug logs that render parameters inline do not prove the driver sent combined SQL text.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Record source-to-query data flow, exact query-building API and which values are bound or structurally interpolated.
   - Prefer reviewed code and existing synthetic repository tests over response symptoms.
   - Distinguish a demonstrable query construction flaw from claims of database access that the evidence does not support.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Bind values through the database API and replace dynamic structural fragments with explicit approved choices.
- Use a least-privilege database role and add tests for rejected structural inputs and normal query behavior.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
