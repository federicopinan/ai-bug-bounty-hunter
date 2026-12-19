---
name: hunt-shadow-api
description: "Trigger: compare authorized current and legacy API versions for security regressions. Inventory documented and observed routes without external services or bulk probing."
---

## Activation Contract

Use when versioned API paths, headers, specifications or release notes indicate historical versions.
Compare equivalent in-scope operations using own-account test data and bounded read-only requests.
A version difference or a reachable old path alone is not a vulnerability.

## Hard Rules

- Only test authorized assets and techniques in the engagement scope.
- No exfiltration, data extraction, or third-party callbacks.
- Capture and replay credentials only for the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Do not scan hostnames, burst requests, or contact web archives.

## Inventory locally

Review existing approved OpenAPI/Swagger specifications, changelogs, mobile traffic and JS bundles.
Record declared base URLs, versions, routes, methods and authentication requirements. Treat a host
found in a specification as unverified until separately checked against the program scope.
Compare path sets and operations, not just version strings. Paths present only in an old spec are
candidates, not proof that the operation is still available.

Versioning can use `/api/v1/` versus `/api/v2/`, a date path, `X-API-Version`, or a media type:

```http
GET /api/users/me HTTP/1.1
Host: target.example
Accept: application/vnd.company.v1+json
```

Compare with the documented current media type or `X-API-Version: 2` using the same own-account
context. Only query in-scope versions and endpoints the program permits. A `200`, `401`, or `403`
can indicate routing but may be a generic gateway response; it does not by itself prove a live API.

## Specifications and route provenance

Candidate paths may include `/openapi.json`, `/swagger.json`, `/v3/api-docs`, and versioned Swagger
paths where specifically authorized. Compare provided local files; do not fetch archives or visit
new hosts. Record where each path came from. Static deprecation pages are not operational endpoints.
Check whether versions are aliases before claiming they run different implementations.

## Behavioral controls

For the same harmless read operation compare current and old versions with no token and with an
operator-owned valid test credential. An expired own token can be an additional permitted control.
Compare response status and a synthetic own-account marker, not another user's data. A `200` for a
public or generic page is not authentication bypass. Do not retain token values.

Compare ordinary invalid input with a valid baseline where the request is read-only and allowed.
Different validation messages or field names can be cosmetic. A security-relevant regression needs
an observed effect, not just an error difference. If sensitive content appears, stop without saving it.
Compare already-observed rate-limit headers and documented policy; do not send bursts or probe OTPs.

## Validation

Run `tools/scripts/scope-guard.py` and verify program rules before a request. Preserve redacted
specification provenance, equivalent request shapes, response differences and controls in the program
folder. Use `build-report.py` for a report of the demonstrated regression; distinguish inventory
candidates from confirmed authorization or validation defects. OWASP API9 describes improper
inventory management, but an obsolete version by itself is not proof of impact.
