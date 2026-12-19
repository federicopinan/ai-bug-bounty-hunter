---
name: hunt-lfi
description: "Trigger: Local file inclusion and path handling review (LFI, CWE-98 and CWE-22). Use scoped controlled tests and evidence to assess the finding."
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

- Review file downloads, template selection, archive extraction and media workers that accept file identifiers.
- Trace client-visible identifiers through path mapping, joins, normalization and filesystem operations.
- Separate simple file reads, template inclusion and archive writes because their trust boundaries differ.

## Authorized Test Procedure

- Map scoped `file`, `page`, `path`, `template` and `download` parameters and record a normal response.
- If explicitly authorized and a non-sensitive synthetic fixture already exists, compare its known marker to a nonexistent fixture through the same endpoint.
- Compare canonical and encoded path handling only against that authorized synthetic fixture; stop at minimum proof.
- An echoed path, error, status difference or delay is not proof that a file was read.
- Do not read system, configuration, credential, source or environment files; do not plant fixtures, poison logs, upload files or invoke wrappers.
- If no approved synthetic file is available, use source review and label runtime file access unverified.

## Control Checks

- Check for a fixed identifier-to-file mapping before considering canonical path checks.
- Review containment against resolved paths and symlink behavior using the effective base and filesystem API.
- Inspect the distinction between an allowed extension and an authorized filesystem object.

## False Positives

- An error containing a file path is not evidence of file inclusion.
- A filename recorded in a request or upload log does not show it reached a file-open or include sink.
- A valid read of an intended public resource does not imply unrestricted file access.

## Validation

1. Review the stored program policy for the artifact. Check its associated asset against local policy with `tools/scripts/scope-guard.py` for the applicable action. Proceed only if the program explicitly authorizes the asset and technique; stop on denial or uncertainty.
2. Check that the evidence under the corresponding `programs/<target>/` folder is scoped, sanitized and sufficient. Cite the artifact and exact relevant lines or record identifiers.
3. Assign confidence based on what the evidence shows:
   - Cite the untrusted identifier, resolved path boundary and the exact file API reached.
   - Use existing local fixtures only; do not enumerate or read sensitive host paths, files or environment data.
   - Report unauthorized-read and executable-inclusion consequences separately and qualify every unobserved effect.
4. Record relevant negative controls, evidence limits and what remains unverified. Do not claim a runtime exploit from inference alone.
5. For an existing finding, use `tools/scripts/build-report.py` to draft a local report from the reviewed record; do not submit it automatically.

## Remediation

- Map known identifiers to fixed resources and use containment-aware file APIs without following untrusted links.
- Add fixture-based assertions for out-of-root path rejection and normal authorized access.

## Output Contract

- State the affected component, expected control and observed behavior.
- Separate a verified code or configuration defect from a suspected issue or an untested consequence.
- Report the scope decision, evidence references, limitations and a concrete remediation.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
