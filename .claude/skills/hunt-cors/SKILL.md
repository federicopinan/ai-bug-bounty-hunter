---
name: hunt-cors
description: "Trigger: investigating CORS or cross-origin message handling on an authorized application. Compare origin policy and browser behavior using synthetic data without extraction."
---

## Activation Contract

Use when an in-scope API or SPA emits CORS headers or handles cross-origin messages.
Produce a bounded, reproducible assessment of cross-origin access to synthetic test data.
Do not contact external services or test beyond the engagement's permitted techniques.

## Hard Rules

- Test only assets and techniques explicitly covered by the program or engagement.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or state changes without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on real user data or unexpected effects.
- Do not install tools, pivot to other hosts or assume optional tools are installed.
- Do not take over domains or deploy test pages on third-party infrastructure.

## Identify candidate policies

Review captured responses for `Access-Control-Allow-Origin` (ACAO),
`Access-Control-Allow-Credentials` (ACAC), `Vary: Origin`, and relevant cache behavior.
Prioritize authorized endpoints returning the operator's own synthetic account marker;
a public health response alone does not demonstrate sensitive-data exposure.
Compare an allowed origin, an unrelated synthetic origin, and `null` one at a time.
A request shape for a controlled test is:

```http
GET /api/me HTTP/1.1
Host: application.example
Origin: https://probe.example.invalid
```

Use only the operator's own authenticated browser session when appropriate; do not
record its cookies. `example.invalid` is a placeholder, not a callback destination.
Record status, ACAO, ACAC, and whether the response contains the expected marker.
Reflection in headers is a candidate, not proof of a browser-readable response.

## Origin matching controls

Compare scheme, host and port as complete origins, not substring matches.
For an illustrative trusted suffix `target.example`, check these offline origin
strings against observed policy without registering or contacting them:

- `https://target.example` and a genuinely trusted subdomain: baseline controls.
- `https://eviltarget.example`: missing separator before the trusted suffix.
- `https://x.target.example.invalid`: missing end anchor.
- `https://target.example.invalid`: prefix-only match.
- `https://evilZtargetZexample`: unescaped dots in a permissive regex.
- `http://target.example`: an insecure scheme is distinct from HTTPS.
- `null`: opaque origin, including sandboxed documents without same-origin privilege.

A reflected trusted subdomain is not itself a bypass; determine whether an
unauthorized origin is realistically controllable without taking it over.
Unusual encoded or backtick origins may not be emitted by the browser: verify
browser serialization before drawing conclusions. HTTP trust also requires a
realistic threat model; do not perform network interception.

## Preflight and message handling

For a permitted read-only assessment, compare an OPTIONS preflight with the actual
GET; a preflight response does not establish what the actual response permits.

```http
OPTIONS /api/me HTTP/1.1
Host: application.example
Origin: https://probe.example.invalid
Access-Control-Request-Method: GET
Access-Control-Request-Headers: x-example
```

Check `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` alongside
ACAO and ACAC. Do not send a state-changing follow-up without explicit permission.
Inspect `message` handlers for validation of `event.origin` before use of
`event.data`: substring, prefix and bare suffix comparisons may match the wrong
origin. Treat postMessage as a separate DOM issue and use only synthetic messages.

## Validation

Use `tools/scripts/scope-guard.py` to check scope before testing. With a permitted,
operator-controlled local test context and own test account, show whether a browser
can read only the synthetic marker across origins; do not forward response bodies.
A null-origin test requires an opaque sandboxed document. Stop if the browser blocks
access or if real data appears. Browsers reject credentialed reads with ACAO `*`;
ACAC alone and command-line header reflection do not establish browser access.
Account for cookie SameSite settings, browser policy and actual origin serialization.
Preserve redacted request/response headers, origin, marker-only result, controls and
scope decision as evidence under the program folder. Explain concrete impact without
claiming access to other users' data. Report through `tools/scripts/build-report.py`.
