---
name: hunt-oauth
description: "Trigger: investigate OAuth or OIDC authorization controls on an authorized application. Compare own-account flows and inert inputs without token disclosure or external callbacks."
---

## Activation Contract

Use for in-scope OAuth, OIDC, social-login or mobile deep-link integrations.
Document the actual control behavior using operator-owned test accounts and authorized clients.
A missing parameter or accepted request alone is not account takeover.

## Hard Rules

- Only assess authorized assets and techniques within program scope.
- No exfiltration, data extraction, or third-party callbacks.
- Capture or replay credentials only for your own test accounts.
- No denial-of-service, destructive action, or state changes without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Never create OAuth clients or accounts for testing without explicit permission.

## Map the flow

From existing authorized traffic identify `/oauth/authorize`, `/connect/authorize`, `/oauth/token`,
`/auth/callback`, `/oauth/callback` and discovery documents. Record client, redirect URI, response
type, state, nonce, PKCE challenge and session context without saving codes or tokens.
Discovery endpoints include `/.well-known/openid-configuration` and
`/.well-known/oauth-authorization-server`. An advertised endpoint is not an authorization grant.

## Redirect validation

Compare the registered callback with a harmless variation on the same approved host. For example:

```http
GET /oauth/authorize?client_id=TEST_CLIENT&response_type=code&redirect_uri=https%3A%2F%2Ftarget.example%2Funregistered-callback&state=synthetic HTTP/1.1
Host: target.example
```

Do not follow unexpected redirects or send codes to another host. Compare exact registered and
unregistered paths, duplicate parameters, and normalization only when permitted. A validator's
acceptance is not evidence that a browser navigates to a different origin; parse the `Location`
locally and distinguish authority from path (`@` after `/` is part of the path). Stop before any
code delivery to an unapproved destination. A reflected input or rejected flow is not a leak.

## State, nonce and PKCE

Using only own-account sessions, compare a normal flow against omitted, changed, or reused `state`.
Check whether a callback is bound to the initiating session and whether it actually completes;
missing state alone is not proof of CSRF, especially if another binding control applies.
Compare OIDC `nonce` with the ID token claim locally and verify signature validation separately.
Check whether an authorization flow requires PKCE and whether a wrong verifier is rejected.
An issued authorization page alone does not prove token exchange succeeds without PKCE.

## Client and identity binding

Where expressly authorized, compare a token issued to your own test client A against a read-only
resource for your own test client B, with a valid B token and no-token controls. Inspect audience,
issuer and subject binding; do not access other people's resources. Different identity providers
can issue the same `sub`, so the relying party should bind identity to issuer as well as subject.
Check dynamic registration configuration without registering a client. `prompt=none` may be normal
for an existing session; do not call silent authentication alone a bypass.

Review callback-page request metadata for exposure of your own synthetic marker; URL fragments are
not sent in normal Referer headers, although application JavaScript can read them. Never transmit
codes or tokens externally. Examine mobile deep-link parsing locally without launching external URLs.

## Validation

Use `tools/scripts/scope-guard.py` and review program policy before testing. Record redacted request
shapes, control outcomes, exact observed behavior and test-account context under the program folder.
Do not store credentials, codes or tokens. Report with `build-report.py`; state the necessary
conditions and avoid claiming token theft or account takeover without permitted reproducible proof.
