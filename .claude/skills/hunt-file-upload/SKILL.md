---
name: hunt-file-upload
description: "Trigger: reviewing authorized file upload and processing boundaries. Compare synthetic file validation and serving controls without planting executable files."
---

## Activation Contract

Use for authorized avatar, attachment, import and document processing flows.
Produce a bounded assessment of input validation, processing and output serving.
Uploads are state changes: use only an explicitly authorized isolated test fixture.

## Hard Rules

- Only assets and techniques explicitly covered by the engagement are in scope.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic markers, minimum proof and stop on real data or unexpected effects.
- No installation, third-party services, pivoting, account creation or implants.
- Never upload webshells, executable payloads, persistence or configuration files.
- Never write outside a designated disposable test fixture.

## Identify processing boundaries

Review captured traffic and authorized configuration for `/upload`, `/avatar`,
`/profile-picture`, `/attachment`, `/import` and document converters.
Map client filename, declared MIME, file bytes, parser, stored name and serving
origin. Confirm whether storage is private, generated names are used, and
`Content-Disposition`, `Content-Type` and `X-Content-Type-Options` match policy.

A synthetic multipart request shape for an explicitly approved test fixture:

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=example

--example
Content-Disposition: form-data; name="file"; filename="marker.txt"
Content-Type: text/plain

SYNTHETIC-MARKER
--example--
```

## Validation controls

Compare a valid benign file with one changed property at a time: mixed-case
extensions, double extensions such as `marker.txt.jpg`, and a declared MIME
that disagrees with benign content. Check whether the server validates a complete
file with the intended parser, not merely its filename, header or leading bytes.
For offline analysis, JPEG begins `FF D8 FF`, PNG `89 50 4E 47 0D 0A 1A 0A`,
GIF `47 49 46 38`, PDF `25 50 44 46`, ZIP `50 4B 03 04`.
Magic bytes alone do not prove a file is valid or safe.

Review filename normalization and null-byte handling; assess archive extraction
path containment and symlink rejection using local synthetic fixtures only.
Do not upload traversal archives or overwrite files. Inspect SVG/HTML serving,
content sanitization, CSP and isolation; do not plant script-bearing uploads.
Review whether Office XML external entities, image and video processors, and PDF
renderers can access network or local files, without triggering those accesses.

## False positives

An accepted file alone does not prove execution or cross-user impact. Distinguish
a safely stored, non-executable blob from a same-origin active document; verify
only the synthetic marker and observed response headers. A mismatched MIME type
may be rejected later by processing. Version banners and known CVEs are leads,
not proof that a particular vulnerable processing path is reachable.

## Validation

Run `tools/scripts/scope-guard.py` before any assessment. Record approval, fixture,
benign request shape, sanitized response headers, baseline and changed-property
result as evidence under the program folder. Stop before real data, unsafe
processing or persistence; do not claim RCE or XSS without permitted proof.
Use `tools/scripts/build-report.py` for supported reports.
