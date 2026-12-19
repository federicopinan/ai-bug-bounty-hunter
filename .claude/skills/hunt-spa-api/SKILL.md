---
name: hunt-spa-api
description: "Trigger: map an authorized SPA's backend API and compare its authentication controls using bounded own-account requests without extracting other users' data."
---

## Activation Contract

Use for a permitted single-page application whose client bundles reference backend routes.
Build a scoped route inventory and compare safe, read-only access with authentication controls.
A protected frontend does not establish that every API route enforces the same policy.

## Hard Rules

- Only test authorized assets and techniques within engagement scope.
- No exfiltration, data extraction, or third-party callbacks.
- Capture credentials only for the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Do not enumerate accounts, collect keys or probe write endpoints as proof.

## Map from observed client artifacts

Review the authorized HTML shell and existing JS bundles for `/static/js/`, `/_next/static/`,
API base paths, route strings and methods. Minified code may concatenate a base such as `/api/v2/`
with a relative `account/profile` segment; record both and the exact provenance. Lazy-loaded
chunks may not be referenced directly by the HTML shell, so an inventory from eager bundles alone
is incomplete. Do not download unrelated bundles or decode secrets.

A discovered `api`, `console`, `dev` or `staging` hostname is not automatically in scope.
Check each host independently before any request; do not pivot or probe unapproved hosts.
Treat public-looking API keys as unverified configuration, not automatic secrets or credentials.

## Compare access controls

Identify an approved harmless own-account read route and a comparable endpoint expected to reject
anonymous users. Capture the baseline behavior without an Authorization header, for example:

```http
GET /api/v2/account/profile HTTP/1.1
Host: target.example
Accept: application/json
```

Compare the same read route with the operator's own authorized test session and without it.
Use a synthetic own-account marker when the program allows. A 401 or 403 can be the correct
control; a generic 200 HTML shell, SPA fallback, or 404 echo is not protected API data.
A `400` validation error alone does not prove authentication bypass: input validation may occur
before the authorization check. Do not supply real user identifiers or retrieve other users' records.

## Interpret routing and authorization

Compare exact route and method from the client with an invalid-path control. A wrong API base or
method can explain a 404; do not blindly sweep routes or send write methods. A database or stack
error can be an information-disclosure signal but does not prove access to data or SQL injection.
CORS headers alone do not prove authenticated cross-origin access; credentials and origin handling
must also be assessed without transmitting data externally.

An own-account-only differential can support an authentication-control finding if the response
shows the protected synthetic marker without a valid credential and the public fallback is ruled out.
Do not infer access to all records, other tenants or administrative actions from a single response.

## Validation

Check asset and technique with `tools/scripts/scope-guard.py` and program policy before requests.
Record redacted bundle provenance, route, method, anonymous and own-account controls, and non-sensitive
response markers under the program folder. Stop on unexpected sensitive data. Use `build-report.py`
to report only demonstrated behavior and its bounded impact; never save tokens or other users' data.
