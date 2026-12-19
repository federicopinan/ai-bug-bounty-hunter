---
name: hunt-cloud-misconfig
description: "Trigger: reviewing authorized cloud storage and service configuration. Assess public access and role policies using synthetic evidence without credential retrieval."
---

## Activation Contract

Use for in-scope cloud storage, serverless services and infrastructure policies.
Produce bounded evidence of configuration or synthetic-resource exposure.
Do not enumerate unrelated resources, retrieve credentials or change cloud state.

## Hard Rules

- Assess only assets and techniques explicitly authorized by the program.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic markers, minimum proof and stop if real data or secrets appear.
- No installation, third-party services, pivoting or account creation.
- Never retrieve instance metadata credentials, assume roles or attempt takeovers.

## Map authorized services

Review authorized configuration for S3, GCS, Azure Blob, Cloud Run, Lambda URLs,
managed databases and Firebase rules. Do not guess bucket names or enumerate
unrelated hosts. Compare intended public assets with sensitive/private resources,
anonymous access rules, public listing, write grants and block-public-access controls.
An HTTP 200, public asset or DNS record alone is not proof of sensitive exposure.

For a designated in-scope synthetic object, a representative read-only request is:

```http
GET /synthetic-marker.txt HTTP/1.1
Host: authorized-storage.example
```

Compare authorized and unauthenticated access using only the owner's approved
test marker. Do not list or fetch real object contents. Assess public-write
claims from policy or a disposable fixture with explicit write permission; do
not plant files or alter production resources.

## Policy and compute boundaries

Inspect sanctioned policy snapshots for anonymous principals, wildcard actions,
resource scope and condition constraints. Review service endpoint authentication,
network exposure and origin protection. A reachable Jenkins login, dashboard or
broker port alone is not unauthenticated administrative access; do not attempt
default credentials or execute consoles.

CloudWatch RUM client snippets can contain `identityPoolId`, `guestRoleArn`
and application IDs by design. Compare the guest role policy to the minimum
`rum:PutRumEvents` scope and its trust conditions. Public identifiers do not
establish that excessive permissions are usable. Do not obtain Cognito credentials,
invoke services, send telemetry or inspect instance metadata.

Review metadata access controls and SSRF defenses in configuration only; do not
request metadata, internal hosts or local files. Look for credential handling
problems without opening credential stores or retaining secret values.

## False positives and evidence

Differentiate intentional anonymous static content from non-public synthetic
objects; distinguish listing permissions from individual object read access.
A wildcard-looking policy may be constrained by conditions and explicit denies.
Version and exposure indicators do not establish an exploitable CVE.
Do not claim a write, role assumption or credential leak from a policy hint alone.

## Validation

Check scope with `tools/scripts/scope-guard.py`. Preserve the scope decision,
sanitized policy excerpt, synthetic request, response status and control results
under the program folder. Stop on actual secrets; notify the owner without copying
or using them. Explain what was actually observed and its limitations, then use
`tools/scripts/build-report.py` for supported reports.
