---
name: hunt-grpc
description: "Trigger: reviewing an authorized gRPC, gRPC-Web or gateway surface. Compare synthetic method authorization, transport and proxy controls without data extraction."
---

## Activation Contract

Use for in-scope gRPC services, browser-facing transcoders and their documented routes.
Produce a bounded comparison of transport, metadata and method authorization.
Do not enumerate unrelated hosts, extract data or invoke destructive RPCs.

## Hard Rules

- Test only explicitly authorized assets and techniques.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic fixtures, minimum proof and stop on real data or unexpected effects.
- No installations, third-party services, pivoting or account creation.
- Test backend ports only if each is explicitly in scope; never pivot through SSRF.

## Transport and schema

Review authorized captured traffic for HTTP/2 ALPN `h2`, content types
`application/grpc`, `application/grpc-web+proto` and `grpc-status` trailers.
Plaintext h2c is a transport risk; never intercept other users' traffic.
Reflection `grpc.reflection.v1.ServerReflection` and health endpoints can be
intentionally public; reflection is an inventory signal, not automatic auth bypass.
Inspect only authorized documentation or descriptors; do not harvest secrets.

A benign unknown method can yield `grpc-status: 12` (UNIMPLEMENTED), identifying
the protocol without proving an authorization defect. Do not scan ports at scale.

## Authorization and proxy controls

Compare unauthenticated and operator-owned test identities on a designated,
read-only method returning synthetic data. A representative gateway shape is:

```http
POST /user.UserService/GetUser HTTP/1.1
Content-Type: application/json
Connect-Protocol-Version: 1

{"user_id":"synthetic-test-id"}
```

Compare the same synthetic object through native gRPC and any in-scope gateway.
Evaluate whether proxy-injected `x-user-id`, `x-tenant-id`, `x-forwarded-for`
or `x-envoy-internal` metadata is stripped and independently authenticated.
Change one synthetic identity value at a time; use only owned test identities.
A direct backend result does not prove the public proxy forwards spoofed metadata.
Do not call secret retrieval or mutating administrative methods.

For gRPC-Web note that a binary data frame uses a one-byte flag, four-byte
big-endian message length and protobuf payload; JSON/Connect routes have distinct
content types. Compare equivalent synthetic requests without assuming that all
transcoders implement the same wire format.

## Interpretation

- `grpc-status: 0` is success, but may represent an intentionally public method.
- `16` UNAUTHENTICATED and `7` PERMISSION_DENIED reject the tested identity.
- `12` UNIMPLEMENTED indicates an unavailable method, not authorization success.
- `3` INVALID_ARGUMENT indicates parsing, not a successful protected operation.
- A nonempty HTTP response or HTTP 200 alone does not establish RPC success.
- Schema exposure and version banners are leads; verify context and reachability.

For CVE-2023-44487 review authoritative patch status and configured mitigations
offline; banners alone may be stale or backported. Never send reset floods or
load tests, and do not infer vulnerability from a slow response.

## Validation

Use `tools/scripts/scope-guard.py` before testing. Preserve the in-scope route,
synthetic identity and object, baseline and comparison, status trailers and
redacted marker-only result as evidence under the program folder. Stop if real
data appears. Explain reachability and observed access without inferring other
tenants' exposure. Use `tools/scripts/build-report.py` for supported reports.
