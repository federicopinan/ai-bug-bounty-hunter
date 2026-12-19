---
name: bb-local-toolkit
description: "Trigger: plan a bug bounty session with locally available tools. Organize scoped recon, source review, validation and reporting without installing or assuming tools."
---

## Activation Contract

Use for an authorized, focused bug bounty workflow when selecting locally available capabilities. Produce a scoped plan and evidence-backed leads, not a claim that software or wordlists are installed. Separate observations from confirmed findings.

## Hard Rules

- Work only on assets and techniques explicitly authorized by the program or engagement.
- No exfiltration, data extraction or third-party callbacks; detect only and stop before sensitive data.
- Do not capture, store or replay credentials except those of the operator's own test accounts.
- No denial-of-service, destructive or state-changing action without explicit permission; never plant files or create accounts.
- Use synthetic markers and the minimum proof; stop on unexpected sensitive data, rate limits or scope uncertainty.
- Do not install tools, use third-party services, or pivot to other hosts. Optional tools may already exist but must not be invoked from this repository.

## Plan and local resources

1. Record the engagement type, exact scope, exclusions and constraints. Check assets with `tools/scripts/scope-guard.py` before testing.
2. Identify the business-critical feature, entry point, trust boundary and intended impact. Choose one or two vulnerability classes and time-box unproductive leads.
3. Map the relevant authenticated and unauthenticated flows, API versions, roles and object identifiers. Compare web and mobile flows only within scope.
4. List available local captures, source files and wordlists without assuming paths or fetching resources. Tools such as Burp, ffuf, nuclei, sqlmap and Semgrep are optional, not prerequisites.
5. Compare a confirmed issue with authorized sibling endpoints; do not assume the same bug or impact propagates.

## Review signals

| Surface | Focus and discriminating check |
| --- | --- |
| Object access | Compare two operator-owned accounts and their synthetic objects; test path, body, nested parent and GraphQL `node` IDs. A status change alone is not proof of access. |
| Authentication | Review session rotation, reset-token expiry and OAuth `state`, PKCE and redirect validation using only operator-owned accounts. |
| URL fetch | Identify imports, image URLs and PDF generation; review URL parsing and destination checks. Do not access metadata, internal services or callbacks. |
| XSS and templates | Trace input into `innerHTML`, `document.write` or template renderers. A unique reflection is not execution; `{{7*7}}` yielding `49` is a lead, not engine attribution. |
| Business logic | Inspect quantity, price, coupons, skipped steps and authorization after role changes. Use synthetic data; obtain permission before writes. |
| APIs | Compare field-level authorization and versions; GraphQL introspection alone is not an access-control finding. |
| CI/CD | Review untrusted event interpolation in `run:`, privileged `pull_request_target` checkouts, artifact provenance, permissions and mutable action references. Do not trigger workflows or inspect secrets. |
| AI agents | Map untrusted prompts and document input to tool permissions; check isolation using synthetic data, without invoking privileged actions. |

For authorized source review, trace untrusted input to sinks such as JavaScript `eval` and `innerHTML`, Python `pickle.loads` and `yaml.load`, or PHP `unserialize`. A Rust `unwrap()` on a network decoding path merits review; an unreachable encoding panic alone is not proof. Check relevant changelogs and already-disclosed issues before reporting.

## Validation

Use a baseline and a distinct synthetic marker; inspect actual response bodies and context, not only status codes. Validate against operator-owned test data, record prerequisites and reproduce the smallest safe proof; do not infer broad impact from a single example. Keep redacted evidence under the program folder, verify scope with `tools/scripts/scope-guard.py`, and prepare the report with `tools/scripts/build-report.py` using the program's rules. Include exact observed behavior, impact, limitations and remediation; leave unproven leads labeled as such.
