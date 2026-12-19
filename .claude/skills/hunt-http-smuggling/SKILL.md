---
name: hunt-http-smuggling
description: "Trigger: HTTP request smuggling, CL.TE, TE.CL, H2.CL, H2.TE, Content-Length versus Transfer-Encoding disagreement, front-end and back-end parsing mismatch, or a CDN and origin that disagree on request boundaries. Detect desync behaviour with low-impact probes and confirm that the effect lands on another client's request."
---

## Activation Contract

Use when a front-end proxy and a back-end origin may disagree about where one request ends and the next begins, so a request can be smuggled inside another. Produces a detection of the desync condition and of any confirmed cross-request effect; never harvests credentials, never poisons a shared cache for other users, and never stresses the target.

## Hard Rules

- Test only hosts covered by the engagement, and only against endpoints the program allows. Confirm the host with `tools/scripts/scope-guard.py` before each probe.
- Probes must be low impact: one malformed request at a time, no concurrency, no bulk loops over paths, no stress of the origin. Respect program rate limits and avoid any request shape that could exhaust a worker or a connection pool.
- Do not harvest or capture credentials. Do not steal another user's session, do not build a "collector" endpoint, do not read other users' headers, and do not use the desync to reach internal administration routes.
- Do not poison a shared cache with content served to other users, and do not persist any injected response for later visitors.
- No third-party callback infrastructure of any kind; the confirmation must be visible in a response you receive yourself.
- Minimum necessary proof: the malformed request, the observed desync behaviour, and the response that shows the effect landed on a request other than your own. Stop once confirmed.

## Vulnerability Model

Request smuggling exploits disagreement between the proxy that receives a request and the server that processes it. The front end forwards one request, the back end splits it into two, and the second part is processed as the start of the next client's request on a reused connection.

Variants:

```
CL.TE  front end honours Content-Length, back end honours Transfer-Encoding
TE.CL  front end honours Transfer-Encoding, back end honours Content-Length
H2.CL  front end speaks HTTP/2 to the client, HTTP/1.1 to the origin; CL is smuggled across
H2.TE  same downgrade, with Transfer-Encoding smuggled across
```

The classic CL.TE shape:

```http
POST / HTTP/1.1
Host: target.example
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

A malformed request that the front end rejects with `400` means the front end enforces RFC 9112 strictly; that closes the classic variants for that deployment.

## Target Suitability

Fingerprint the front end before investing time:

```
curl -sI https://target.example/ | grep -i "^server:"
curl -sI https://target.example/ -o /dev/null -w "%{http_version}\n"
```

| Front end | CL.TE / TE.CL | H2.CL / H2.TE |
| --- | --- | --- |
| Nginx 1.21+, Caddy 2.x, Envoy 1.20+ | Rejected (RFC-strict, `400` on CL+TE) | Sometimes viable on HTTP/2 ingress |
| HAProxy 2.4 and older | Historically vulnerable | Rarely viable |
| CDN with an HTTP/1.1 origin | Rarely viable | Viable, the dominant modern topology |
| Cloud edge to object storage or function origin | Rarely viable | Viable |
| Older F5 BIG-IP, Citrix ADC, Squid 3.x, older Apache Traffic Server | Historically vulnerable | Case by case |
| Custom Python or Go proxy | Frequently viable | Case by case |

When the front end returns `400` on a request that carries both headers, treat the classic variants as closed and record that observation. Do not keep probing a hardened edge.

## Detection Steps

### Step 1 — Confirm the disagreement

Send one malformed request and read the response. The classic indicators are a `400` from the front end while the back end keeps waiting for more of the body, a duplicated or shifted response, or a request that the server processes twice.

Timing is a supporting signal only: a probe whose response is delayed by roughly the timeout of an injected delay suggests the back end is waiting for the remainder of the body.

### Step 2 — Prove the effect lands on another request

A timing difference in your own browser is parser disagreement, not exploitable smuggling. The effect must land on a request issued by a different client or session. Confirm it with your own second connection: send a smuggled request that changes a response attribute you control, then observe from a second, independent connection that the attribute appears where it should not.

Never use this to capture another user's headers or session. The proof is a response you can read yourself.

### Step 3 — Confirm the chain you intend to report

Only confirm the chain you will report, and only with minimal effect:

- Front-end authorization bypass: a smuggled request for a route the front end blocks externally reaches the origin. Prove it with a route you are authorized to test and a harmless marker, never with administrative data.
- Response injection: the smuggled request's body appears in the response the front end returns. Prove it with an inert marker.
- Cache behaviour: confirm that the front end caches the response of the injected request for the origin path. Prove it on a URL only your own session can request, and clear it afterwards. Do not leave injected content in a shared cache.

## Tools

Optional tooling the operator may already have: `smuggler.py` and `h2csmuggler` for raw HTTP/2 and desync probes, and a commercial proxy extension for request smuggling checks. None of them is installed by this repo, and none is required: manual requests with `curl --http2` or a raw socket cover the same probes.

## False Positives

- The front end answers `400` on CL+TE: RFC-strict parsing, no desync.
- The delay comes from the application being slow, not from a waiting back end. Re-test with a second connection before claiming anything.
- The duplicated response is caused by a retrying client or a normal redirect, not by a desync.
- The effect you observed came from your own connection reuse, not from a shared keep-alive queue.

## Validation

Proof for a report:

1. The exact malformed request and the raw response, showing the front-end and back-end disagreement.
2. The independent second connection showing the effect landed outside your own request.
3. The chain you confirmed, with the inert marker, and the cleanup of any state you created.

Store the evidence under `programs/<target>/vulns/<finding-slug>/` with `tools/scripts/evidence-vault.py`, confirm scope with `tools/scripts/scope-guard.py`, and draft the report with `tools/scripts/build-report.py`. State the variant, the front-end stack you fingerprinted, the confirmed chain, and the chains you did not test.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
