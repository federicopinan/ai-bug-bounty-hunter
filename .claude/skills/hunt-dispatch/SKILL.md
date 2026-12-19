---
name: hunt-dispatch
description: "Trigger: selecting available hunt guidance from an authorized engagement's observed technology signals. Produce an offline advisory, never automatic probes or authorization."
---

## Activation Contract

Use after the operator supplies an authorized scope and engagement mode.
Select relevant available skills from already captured, sanitized evidence.
Produce an advisory taxonomy; do not probe, install, or silently expand scope.

## Hard Rules

- Restrict assets and techniques to explicitly authorized engagement scope.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic markers, minimum proof and stop on real data or unexpected effects.
- No installation, third-party services, pivoting or account creation.
- Discovered hosts are report-only until separately authorized; do not probe them.
- Do not echo, log or persist credentials or sensitive scope documents.

## Inputs and false positives

Record the specific authorized host, evidence source and capture time for each
signal. A CDN banner identifies an edge, not necessarily the origin application.
Redirect destinations require separate scope authorization; do not follow them
automatically. Treat an incomplete inventory as unknown, not absence of a service.

Where authorized captures exist, compare two nonexistent path controls at the
same host and path depth: record status, body length and a sanitized body hash.
An identical application shell may be a soft 404. A CDN access-denied page can
be edge behavior rather than an application response. Differences are leads,
not proof of a real handler.

## Signal-based advisory

Map observed signals to available skills, keeping their individual safety rules:

- `Access-Control-Allow-Origin` → hunt-cors.
- `postMessage` or `dangerouslySetInnerHTML` → hunt-dom.
- `application/grpc` → hunt-grpc; GraphQL query body → hunt-graphql.
- `X-Cache`, `Age` or cache-key evidence → hunt-cache-poison.
- `.github/workflows`, Jenkins or GitLab CI → hunt-cicd.
- Cloud storage or serverless configuration → hunt-cloud-misconfig.
- Checkout or verification state transitions → hunt-business-logic.
- Attachment, avatar or import flow → hunt-file-upload.

Prefer directly relevant identity and exposed platform boundaries before generic
class signals; cap conditional platform selections at eight and label overflow
as deferred. A signal on one host does not establish the stack on another.
If a named skill is absent, say unavailable; do not install or assume it exists.

## Engagement and session controls

Distinguish red-team from WAPT and blackbox from greybox according to operator
input. For greybox, use only the operator's own existing test account and verify
session, role and MFA state with a permitted low-cost read before authenticated
assessment. A 401, 403 or step-up challenge is not a valid session; report it
rather than silently switching modes. Do not store or repeat session material.

For any delegated work, transmit explicit authorized hosts and technique limits;
deny action-executing endpoints before applying read-shaped allowlists.
Names such as `refund`, `transfer`, `create`, `update`, `delete`,
`reset`, `send` and `generate` are not made safe by a `status` suffix.

## Validation

Use `tools/scripts/scope-guard.py` before testing, and keep scope decisions,
sanitized evidence, selected and deferred skills under the program folder.
Output mode, host-specific signals, selected skills and reasons; state unknowns.
Do not claim findings from fingerprints. Use `tools/scripts/build-report.py`
for supported reports after separate validation.
