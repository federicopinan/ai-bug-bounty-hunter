---
name: hunt-nosqli
description: "Trigger: NoSQL query-construction review (NoSQL injection, CWE-943). Use scoped controlled tests and evidence to assess the finding."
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

- Review JSON filters, login lookup logic and query-builder adapters at document database boundaries.
- Trace nested objects and arrays through request parsing and schema validation to actual query objects.
- Include second-order reuse of saved filter values and features that support expressions or regular expressions.

## Authorized Test Procedure

- Map authorized JSON search and filter inputs and compare a normal scalar with a structurally different input one field at a time.
- In an isolated synthetic fixture, compare a scalar field with an operator-shaped object such as `{"name":{"$ne":"synthetic"}}`.
- Record whether input validation rejects the object or query semantics change on synthetic records only.
- Compare expected scalar behavior and invalid-type controls; a database error alone does not establish injection.
- Do not extract records, enumerate values, run timing loops, probe other accounts or pivot to database services.
- A changed result alone does not establish authentication bypass; verify only against the operator's own authorized test account when explicitly permitted.

## Control Checks

- Require typed scalar values where filters expect scalars; reject objects or arrays not in the input contract.
- Build query structure from trusted code and approved mappings rather than merging arbitrary request objects.
- Check that authentication lookup and credential verification are independent, and constrain costly query constructs.

## False Positives

- An invalid-type error can indicate that validation correctly rejected the input.
- A difference in status, record count or timing can arise from ordinary filtering or load.
- A MongoDB or Redis dependency alone provides no evidence of an injection path.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Cite the parsing, type validation and query-construction boundaries; distinguish operator interpretation from ordinary values.
   - Use authorized synthetic fixtures to support claims about query semantics; do not retrieve other users’ records.
   - Do not infer disclosure or authentication bypass from a construction flaw alone.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Use strict schemas, construct typed predicates explicitly and reject unexpected fields before query construction.
- Assert expected rejection and ordinary scalar behavior with isolated synthetic records in application tests.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
