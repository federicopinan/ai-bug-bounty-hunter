---
name: hunt-jwt-crypto
description: "Trigger: assess JWT signature or claim verification in an authorized application. Compare synthetic tokens for the operator's own accounts without extracting others' data."
---

## Activation Contract

Use when an in-scope application accepts JWTs in a bearer header or cookie.
Compare verifier behavior for controlled test tokens and report only demonstrated consequences.
This guidance does not authorize testing or automated scanning.

## Hard Rules

- Test only authorized assets and techniques in the program scope.
- No exfiltration, data extraction, or third-party callbacks.
- Capture and replay credentials only for your own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Do not enumerate users, crack secrets, or attempt administrative actions.

## Identify the verifier

Locate a token belonging to your own test account in the permitted login flow or request.
A JWT has three base64url segments: `header.payload.signature`; decoding is not verification.
Review its algorithm, issuer, audience, expiry and claim names locally without recording the token.
Public key discovery may use an in-scope `/.well-known/jwks.json` or `/jwks` endpoint.
A public key is not a secret and its presence alone is not a vulnerability.

## Signature controls

On an authorized read-only endpoint, compare a valid own-account token, an invalid-signature
control, and a synthetic modification of that same token. For unsigned-token handling the shape is:

```text
header:  {"alg":"none","typ":"JWT"}
payload: {"sub":"<own-test-account>","marker":"synthetic"}
token:   base64url(header).base64url(payload).
```

Preserve the application's required own-account claims. Test permitted `none` case variants if
needed; acceptance of a malformed request or a generic 200 page is not authentication proof.
Confirm the endpoint recognizes the synthetic own-account identity or marker rather than merely
returning a public response. A rejected invalid-signature control strengthens the comparison.

For an originally RS256 token, algorithm confusion arises if a verifier accepts HS256 and uses its
RSA public key as an HMAC key. In a permitted isolated test, compare an own-account HS256 token
signed using that public key against a token signed with an unrelated key and the original RS256
control. Do not change to a real third-party identity. Acceptance of a modified claim demonstrates
verification failure only if the server uses that claim in a protected response.

## Key provenance and claims

A `jwk` header can carry an embedded public key; trusting an unapproved embedded key is different
from trusting the configured issuer key. In an authorized isolated test, use a synthetic key pair
and own-account claims; compare with an untrusted-key rejection control.
Review `kid`, `jku`, and `x5u` as key-selection inputs, but do not use file traversal, network
fetches, external JWKS endpoints or other-host routing. Detect only; do not extract files or keys.

Compare allowed synthetic alterations of `exp`, `nbf`, `aud`, and `iss` against valid and rejected
controls. For tenant-related `org_id`, `tenant`, `account_id`, `workspace_id`, or `customer_id`,
use only operator-owned test accounts and resources when the engagement expressly permits it.
Do not retrieve other users' data. A 200 returning public content or an unchanged self-response
is not proof of privilege escalation. Verify whether the server actually used the altered claim.

## Validation

Check target scope and program rules with `tools/scripts/scope-guard.py` before live requests.
Record redacted request shapes, decoded synthetic claim differences, endpoint response and controls
under the program folder; never save token values. Stop if any unrelated sensitive data appears.
Use `build-report.py` to report the observed verifier behavior and demonstrated impact, not an
assumed admin compromise. Optional local JWT tooling may already be available to the operator;
this repository does not install, download, or invoke it.
