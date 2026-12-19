---
name: hunt-host-header
description: "Trigger: investigate suspected Host header injection in an authorized application. Compare synthetic host and path inputs without callbacks, extraction, or shared-cache disruption."
---

## Activation Contract

Use when an in-scope application builds absolute URLs, processes proxy headers, or routes by Host.
Produce a bounded differential and evidence, not an automatic vulnerability or severity claim.
Only perform request types and account actions expressly permitted by the engagement.

## Hard Rules

- Test only assets and techniques authorized by the program and scope.
- No exfiltration, data extraction, or third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No tool installation, third-party services, or pivoting to other hosts.
- Avoid shared-cache poisoning; use a program-approved isolated test environment or do not test persistence.

## Identify the input

Review reset, verification, invitation, OAuth/OIDC and absolute-URL features; proxies and CDNs may
trust inputs differently from the application. Record the normal status, Location, response body
and relevant caching headers before changing one input at a time.

Candidate headers include `Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`,
`X-HTTP-Host-Override`, and `Forwarded`. Path overrides are separate: `X-Original-URL`,
`X-Rewrite-URL`, and `X-Override-URL`. Use an inert reserved marker such as `marker.invalid`;
never follow generated links or cause a request to the marker host.

## Compare host-derived output

For a permitted read-only endpoint compare the baseline against this request shape:

```http
GET / HTTP/1.1
Host: target.example
X-Forwarded-Host: marker.invalid
```

Look for the marker in `Location`, canonical URLs, `<base>`, script URLs or OIDC discovery fields.
Repeat with one candidate header per request. A reflected value alone is not proof of cache poisoning,
SSRF, account takeover, or a usable redirect.

If a reset action is explicitly authorized, use only your own test account and compare the host in
its reset email with the baseline. Do not follow the modified link; redact the token from evidence.
An HTTP echo does not establish that the mailer used the injected host.

## Cache and routing controls

Inspect `Cache-Control`, `Age`, `Vary`, `Via`, `X-Cache` and `CF-Cache-Status`. A `MISS` or
`Age: 0` alone does not establish a shared cache. `Vary` is useful but does not fully describe a
CDN's cache key. Reflection in only the modified request is not cache poisoning.
Only in an explicitly approved isolated cache, compare a marker response with a clean request for
the same unique key. A clean response containing the marker supports persistence in that environment;
it does not establish production-wide impact. Do not contaminate a shared production cache.

Host-based upstream routing and path overrides operate at different layers. Do not send metadata,
internal-host or third-party routing probes. For a specifically authorized harmless in-scope path,
compare a direct request with a request to `/` carrying `X-Original-URL: /safe-test-path` or
`X-Rewrite-URL: /safe-test-path`. A status difference alone may be ordinary routing, not ACL bypass.

## OAuth and OIDC

Compare `GET /.well-known/openid-configuration` with and without an inert forwarded-host marker.
Inspect `issuer`, `authorization_endpoint`, `token_endpoint` and `jwks_uri`; do not follow changed
URLs. A reflected issuer is a signal, not evidence that an authorization code or token was stolen.
For a permitted authorization request, keep the redirect URI on the authorized application and use
only your own test account; do not send codes or tokens to another host.

## Validation

Run `tools/scripts/scope-guard.py` for the target and verify program rules before any live action.
Record the baseline and changed request, response differences, cache context, and redacted evidence
under the program folder. Confirm only the behavior actually observed; do not infer downstream impact.
Use `build-report.py` for a reproducible report and cite verified technique sources, not invented IDs.
PortSwigger's Practical Web Cache Poisoning and Web Cache Entanglement describe the cache mechanism;
reflection is not itself a shared-cache finding.
