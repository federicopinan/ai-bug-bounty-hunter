---
name: hunt-source-leak
description: "Trigger: assess an authorized source or build-artifact exposure. Identify publication signals without extracting secrets, repository history, or private source."
---

## Activation Contract

Use when a permitted application exposes source maps, specifications or build metadata.
Identify the minimum reproducible exposure and assess whether its contents are intended public.
Do not reconstruct repositories, collect credentials or download private source trees.

## Hard Rules

- Test only authorized assets and techniques in program scope.
- No exfiltration, data extraction, or third-party callbacks.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Do not request sensitive configuration, credential stores or repository history.

## Identify public build artifacts

Review already provided JS bundles and HTML for `sourceMappingURL`, `asset-manifest.json`,
`_next/static/`, build IDs, public API paths and versions. Check scope for each referenced host;
a hostname in a bundle is not authorization to contact it. Compare observed references against the
program's intended public artifacts before treating them as findings.

Where explicitly permitted, inspect headers for a specifically observed source-map path:

```http
HEAD /static/js/main.example.js.map HTTP/1.1
Host: target.example
```

A 200 HEAD or JSON content type is only a signal; an HTML soft-404 or generic response is possible.
A map may contain `sources` and `sourcesContent`; do not reconstruct or save source contents.
Use only an approved non-sensitive indicator to distinguish a map from a fallback page. Stop if
unexpected sensitive data appears. A redeployment can change hashed filenames; compare the current
observed bundle reference before concluding that a stale map URL returning 404 is remediation.

## Specifications and metadata

If the program permits, inspect one documented or previously observed `/openapi.json`,
`/swagger.json`, or `/api-docs` endpoint. A specification's `paths`, `info.version` and security
schemes describe an interface but do not themselves prove unauthorized access. Avoid collecting
private schemas or content. `robots.txt`, `security.txt`, manifests and build-info can reveal
public paths or version signals; their presence alone is typically informational.

A version or commit hash is not proof of a vulnerable deployment. A referenced internal hostname
is not permission to visit it. Check version-specific advisories separately and do not assume
an API path exposes another user's data.

## Sensitive artifact boundary

Do not fetch `.env`, `.git` objects, configuration files, backups, or secret-bearing debug pages.
Do not reconstruct source maps, list repository history, decode candidate secrets, or use discovered
keys. If an already-provided artifact unexpectedly contains credentials, stop, avoid retaining the
value and follow the program's disclosure process. A public-looking key can be intentionally public;
its name or appearance alone does not establish privilege or impact.

## Validation

Use `tools/scripts/scope-guard.py` and verify program policy before any request. Preserve redacted
artifact URL, response status, content type, relevant non-sensitive indicator and fallback control
under the program folder. Record the current asset hash without storing sensitive bodies.
Use `build-report.py`; distinguish a reachable artifact from demonstrated sensitive disclosure and
avoid claiming impact from assumed credentials or unpublished source.
