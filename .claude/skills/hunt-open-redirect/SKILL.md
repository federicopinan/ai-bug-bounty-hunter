---
name: hunt-open-redirect
description: "Trigger: open redirect, redirect parameter, next/url/return, Location header pointing off-origin, or phishing chain on a trusted domain. Detect server-side and DOM-based redirect sinks, and evaluate the OAuth redirect_uri chain without capturing anyone else's authorization code."
---

## Activation Contract

Use when a parameter or route on the target can drive the browser or the server to an off-origin destination. Produces a detection with the request, the response `Location` header and the sink type; evaluates severity by chain, and never completes a flow that captures another user's authorization code.

## Hard Rules

- Test only hosts and routes covered by the engagement; confirm the host with `tools/scripts/scope-guard.py` before each request.
- Use a redirect target you own and control (for example a host under a domain you registered), and never point the test at a third-party service.
- For OAuth chains, use your own test account and your own client registration. Do not complete or replay an authorization flow that would capture another user's code or token.
- Detect only. Do not harvest tokens, do not build phishing pages, and do not send traffic to any off-origin host other than your own controlled target.
- No bulk spraying of candidate parameters, no denial-of-service, no automated redirect chains. Keep request volume at a manual rate and stay inside program rate limits.
- Minimum necessary proof: the request, the response `Location` header, and one browser confirmation. Stop there.

## Vulnerability Model

An open redirect lets an attacker send a victim to an arbitrary destination through a trusted origin, which lends credibility to a phishing link. Alone it is usually rated Low. It matters when it chains:

| Chain | Impact |
| --- | --- |
| Open redirect accepted as an OAuth `redirect_uri` | Authorization code sent to the attacker's destination, account takeover. |
| Open redirect on a login or logout route | Forced sign-in with attacker-controlled credentials, session fixation. |
| Server-side fetch of the redirect target | Server-side request forgery against internal services. |
| Open redirect on a download or webhook confirmation route | Abuse of a trusted domain for malware delivery or link reputation. |

## Attack Surface

Parameter names commonly used for the destination:

```
?redirect=  ?next=  ?url=  ?return=  ?returnTo=  ?continue=  ?dest=
?destination=  ?go=  ?forward=  ?location=  ?target=  ?redir=
?redirect_uri=  ?callback=  ?checkout_url=  ?success_url=  ?cancel_url=
/logout?returnTo=  /login?next=  /sso?callback=
```

Look for the same names in query strings, path segments, form fields, and JSON bodies.

## Detection Steps

### Step 1 — Enumerate candidate parameters

Derive candidates from the route inventory and from responses that already redirect. Do not run bulk scanners; filter the known inventory by parameter name.

### Step 2 — Server-side redirect check

Request the candidate with a controlled destination and inspect the response without following it:

```
curl -s -D - -o /dev/null --max-redirs 0 \
  "https://target.example/redirect?url=https%3A%2F%2Fredirect-target.example%2Flanding"
```

The signal is a `3xx` response whose `Location` header points off-origin to the controlled target. Record the status code, the full `Location` value and the request.

### Step 3 — Parser-confusion shapes

The redirect validation may only look at the string prefix, the scheme, or the first host label. Test the shapes that follow from that:

```
https://redirect-target.example/landing
//redirect-target.example/landing
/\redirect-target.example/landing
https://target.example@redirect-target.example/landing
//redirect-target.example/%2F..
%2Fredirect-target.example/landing
https://redirect-target.example%00.target.example
https://redirect-target.example%09
https://target.example.redirect-target.example/landing
https://redirect-target.example/#.target.example
```

Only test what the program's safe-harbor terms allow, and stop after one working shape.

### Step 4 — DOM-based redirect

Server-side header inspection misses redirects performed in the browser. Look in the client bundle for a navigation sink fed by the location:

```
grep -rEn "location *=|location\.(href|assign|replace)\(|window\.open\(" <client-bundle-dir> \
  | grep -iE "location\.(hash|search)|URLSearchParams|getParameter|referrer"
```

Confirm in a browser with your own controlled destination: the classic shape is a parameter read from `location.search` or `location.hash` and assigned to `location`. A `curl` request cannot confirm this class.

### Step 5 — OAuth chain

If the target uses OAuth or OIDC, check whether `redirect_uri` accepts a redirect on the same origin as the callback:

```
https://target.example/oauth/authorize
  ?response_type=code
  &client_id=YOUR_TEST_CLIENT
  &redirect_uri=https%3A%2F%2Ftarget.example%2Fredirect%3Furl%3Dhttps%3A%2F%2Fredirect-target.example%2Flanding
```

Proof of the class is that the authorization server accepts a `redirect_uri` pointing at an off-origin destination, and that it resolves to your controlled target. Use your own test client and your own account; do not complete a flow that would deliver a code to an address you do not control, and never reuse a captured code.

### Step 6 — Server-side fetch

If the application fetches the redirect destination itself, the class is server-side request forgery rather than open redirect. Prove it by observing an outbound request to your controlled target. Do not aim the fetch at internal administration endpoints, cloud instance metadata services or any other host you are not authorized to test.

## False Positives

- The redirect target is on an allow-list the program recognizes (for example the same registrable domain or a documented identity provider).
- The `Location` value is relative and stays on the same origin.
- The route always redirects to a fixed internal destination and ignores the parameter.
- The parameter is echoed but never used as a navigation target.
- The behavior only reproduces for a malformed request that the application rejects in production.

## Validation

Proof for a report:

1. The exact request with the parameter and the controlled destination.
2. The response `Location` header, unfollowed.
3. A browser confirmation that the navigation to the controlled target actually happens.
4. For the OAuth chain: the authorization server response showing the accepted `redirect_uri`.

Store evidence under `programs/<target>/vulns/<finding-slug>/` with `tools/scripts/evidence-vault.py`, confirm scope with `tools/scripts/scope-guard.py`, and draft the report with `tools/scripts/build-report.py`. State the sink type (server-side, DOM-based, OAuth parameter), the chains you could confirm, and the chains you did not test.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
