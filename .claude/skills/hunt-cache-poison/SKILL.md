---
name: hunt-cache-poison
description: "Trigger: assessing authorized cache key and origin parsing differences. Compare synthetic markers in isolated cache fixtures without affecting shared users."
---

## Activation Contract

Use for permitted CDN, reverse proxy and application cache investigations.
Compare key construction, response storage and origin behavior with synthetic data.
Never poison a shared production entry or expose another user's cached response.

## Hard Rules

- Test only assets and techniques explicitly authorized by the engagement.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic markers, minimum proof and stop on real data or unexpected effects.
- No installation, third-party services, pivoting or account creation.
- Use only an isolated cache fixture explicitly approved for state-changing tests.
- A random query string is not proof that a cache key is isolated.

## Map cache behavior

Inspect authorized responses for `Age`, `X-Cache`, `CF-Cache-Status`,
`Via`, `Cache-Control`, `Surrogate-Control` and `Vary`.
A cache HIT or an increasing Age is a clue, not proof of cross-user impact.
Compare origin and cache handling of host, scheme, path, query and authentication.
A client `Cache-Control: no-cache` request does not guarantee bypass of storage.

## Unkeyed input

In an approved isolated fixture, compare a clean baseline with a single synthetic
header change and then a clean request from a separate test client:

```http
GET /synthetic-page?case=fixture-1 HTTP/1.1
Host: application.example
X-Forwarded-Host: marker.example.invalid
```

Review reflection in redirects, canonical links, response body and CSP. Compare
`X-Host`, `Forwarded`, `X-Original-URL`, `X-Rewrite-URL`,
`X-Forwarded-Scheme`, `X-HTTP-Method-Override` and `Origin` only when
authorized. `marker.example.invalid` is an inert marker, not a destination.
Determine whether input is part of the cache key and whether `Vary` is honored.
A reflected header by itself is not evidence of a shared cached response.

## Cache deception

Compare route normalization and static-extension rules for a synthetic account
page, for example `/test-account/profile.css` versus `/test-account/profile`.
Use only operator-owned synthetic data and an isolated cache; check whether the
origin returns dynamic content while the cache treats the path as static.
Check `private`, `no-store`, authentication and tenant partitioning.
A second unauthenticated test client observing the synthetic marker after a
controlled fill can demonstrate the boundary failure. Stop if actual data appears.

Inspect method-key and origin-key rules, including CORS `Origin` and ACAO,
without producing an error response on shared assets. Do not use request smuggling,
oversized headers, poisoned errors, repeated fills or cache re-poisoning.
No cache-busting parameter guarantees a safe production experiment.

## Validation

Check scope with `tools/scripts/scope-guard.py`. Preserve the fixture isolation
approval, clean baseline, single changed header or path, response headers, marker
and separate-client result under the program folder. Do not claim poisoning from
reflection alone or claim private data disclosure from synthetic-only proof.
Use `tools/scripts/build-report.py` for supported reports.
