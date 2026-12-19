---
name: hunt-rce
description: "Trigger: Remote code execution risk review (command/code injection, CWE-78 and CWE-94). Use scoped controlled tests and evidence to assess the finding."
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

- Review process runners, interpreters, template rendering, expression evaluation and conversion workers.
- Trace request fields or stored properties to command construction, executable selection and runtime evaluation.
- Inspect dependency configuration and deserializer usage as separate trust boundaries, not as execution proof.

## Authorized Test Procedure

- Map authorized inputs reaching execution, template or conversion endpoints; capture a normal request and response.
- Preserve the actual request content type: an HTML form may require form encoding rather than JSON.
- Begin with harmless template arithmetic such as `{{7*7}}`, `${7*7}`, or `<%= 7*7 %>`; compare with a different arithmetic control.
- A calculated result supports expression evaluation, not operating-system execution.
- If the engagement explicitly allows a bounded command-execution test, use only a non-destructive synthetic output marker; stop at in-band proof.
- Do not deploy shells, create files, invoke network callbacks, read credentials or perform privilege escalation.
- Record the request field, exact output, control, principal and observed execution context; do not infer privileges.

## Control Checks

- Identify executable, argument vector and shell mode; passing arguments separately does not make interpreter flags harmless.
- Check that programs, templates and expressions are fixed or selected from a narrow trusted set.
- Verify worker permissions, filesystem access and network restrictions independently of input handling.

## False Positives

- A package version or exposed feature can justify review but does not show that an execution sink is reachable.
- A rendered arithmetic result does not establish OS command execution.
- A server error, timeout or process-name mention in a response is not code execution proof.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Record source, guards, exact execution API and interpreter mode from permitted code or configuration.
   - Separate confirmed unsafe data flow from an unverified claim of runtime execution or privilege.
   - Use only authorized sanitized synthetic evidence; command execution requires explicit permission and minimal proof.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Remove interpretation of untrusted input; use fixed executables and structured, typed arguments instead.
- Isolate processing with narrowly scoped privileges and add tests that input stays data at the execution boundary.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
