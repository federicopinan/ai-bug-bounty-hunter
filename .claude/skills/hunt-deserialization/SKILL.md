---
name: hunt-deserialization
description: "Trigger: Unsafe deserialization review (CWE-502). Use scoped controlled tests and evidence to assess the finding."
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

- Review state tokens, serialized messages, uploads, caches and queues for native-object reconstruction.
- Identify the actual decoder in use for Java serialization, PHP objects, Python Pickle or YAML, .NET ViewState, or Ruby Marshal.
- Trace the trust boundary before parsing, including intermediate encodings and producers.

## Authorized Test Procedure

- Inspect authorized request bodies, state fields and cookies for format clues: Java `rO0A`, PHP `O:`, Python pickle protocol bytes, or `__VIEWSTATE`.
- Compare a valid operator-owned synthetic fixture with a harmless malformed control and capture parser errors without retaining tokens.
- Format signatures and differing errors are leads, not proof of code execution or unsafe object construction.
- In an isolated application test, inspect whether integrity validation and an explicit type allowlist occur before object construction.
- Do not construct gadget chains, execute commands, upload files or use network callbacks.
- Record the reachable decoder, validation order and limitations; separate an unsafe configuration from unverified runtime impact.

## Control Checks

- Check whether the decoder can instantiate arbitrary types or invoke type-specific behavior.
- Review schema and type allowlists and whether required integrity checks happen before any risky decoding.
- Inspect queue and storage producers; internal infrastructure alone does not make content trustworthy.

## False Positives

- A format signature, opaque token or base64 string does not identify the actual parser conclusively.
- Encoding and encryption are not proof of input integrity or restricted types.
- A rejected format or missing class error is not evidence that code was executed.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Record the untrusted producer, decoding path, runtime options and point of integrity validation.
   - Use authorized synthetic test evidence; do not construct gadgets or use callbacks.
   - Report an unsafe decode path separately from any unobserved gadget availability or execution.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Replace native-object reconstruction with schema-validated data formats; require authenticated integrity where indicated.
- Add fixture-based rejection tests for unexpected types before object construction.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
