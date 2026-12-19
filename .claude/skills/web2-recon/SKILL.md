---
name: web2-recon
description: "Trigger: map an authorized web2 surface from supplied artifacts. Classify offline evidence without crawling or scanning."
---

## Activation Contract

Review already supplied DNS, host, URL, JavaScript and API artifacts.
Produce a prioritized, scoped surface inventory with confidence and evidence gaps.
Do not run network discovery, crawling, scanning or automated monitoring.

## Hard Rules

- Restrict work to assets and techniques covered by the engagement or program.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service or destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop if scope or safety is unclear.
- Do not install tools, contact third-party services, or pivot to other hosts.
- Never register accounts, claim resources, bypass controls or validate discovered secrets.

## Scope and inventory

- Review inclusions, exclusions, allowed techniques and engagement window first.
- Organize supplied subdomain, host, URL and capture records by source and UTC time.
- Deduplicate carefully without merging distinct schemes, ports, paths or methods.
- Treat a sibling domain or dangling CNAME as a candidate, not automatic authorization.
- Distinguish historical URLs from currently observed behavior and note stale evidence.
- A response from an asset does not establish ownership, scope or vulnerability.

## Classify URLs and application surfaces

- Group supplied paths into API, upload, admin, debug, authentication and public content.
- Flag parameters such as `id`, `user`, `file`, `path`, `url`, `redirect` and `next`.
- Note token-like parameters without retaining or exposing their values.
- Map likely IDOR, SSRF, injection, redirect and file-handling leads to their input locations.
- Read supplied OpenAPI paths, methods, schema properties and documented authorization.
- Review `/swagger`, `/openapi.json`, `/v3/api-docs` and `/graphql` only if present in artifacts.
- A spec, schema or potentially privileged field is a lead, not proof of missing authorization.
- A 403 or 404 for one documented path does not prove other paths are absent.

## JavaScript and stack signals

- Review supplied script references, source-map metadata and endpoint strings.
- Record likely external or sibling hosts as unverified candidates, never as scope expansions.
- Identify potential secret indicators without copying, testing or replaying values.
- Compare captured Server and X-Powered-By headers with bundle path hints.
- `/_next/static/` and `/_nuxt/` can suggest frameworks; proxies and stale bundles mislead.
- Session-cookie names can suggest a stack but never record the cookie values.
- Framework detection guides review, not vulnerability or version confirmation.

## False positives and prioritization

- Compare DNS, HTTP response and provider fingerprints before flagging a dangling resource.
- Provider error pages may reflect an existing distribution or an empty site.
- A 404 or an error banner alone never proves a resource is unclaimed or claimable.
- Rank findings by scope, observed exposure, relevance and confidence, not bounty heuristics.
- Compare supplied snapshots for changes, preserving timestamps and incomplete coverage.
- Stop when scope is unclear or existing captures show WAF blocks or rate limits.

## Validation

Check assets and techniques with `tools/scripts/scope-guard.py` against program scope.
Preserve minimum necessary redacted evidence under the program folder.
Distinguish discovered surface, inferred hypothesis and reproducible security impact.
Use `tools/scripts/build-report.py` for evidence-backed findings, not unconfirmed leads.
