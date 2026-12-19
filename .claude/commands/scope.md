---
name: scope
description: "Usage: /scope <target> -- check the engagement scope deterministically and import a program scope file as an advisory proposal."
---

# /scope

Mandatory pre-flight gate. Verify that an asset is in scope **before** any HTTP
touch. The decision is made by code (`tools/scripts/scope-guard.py`), never by
model judgment: deny wins, default deny.

## When to Use

- Before recon, hunting, validation or reporting against a host or URL.
- After importing a program scope file for a target.
- Whenever the operator names a new asset that was not yet checked.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` (letters, digits, dots, dashes, underscores) |
| host or URL | The concrete asset to check (no wildcards allowed) |
| action | One of `recon`, `scan`, `fuzz`, `exploit`, `validate`, `report` |

## Step 1 — Gate the asset

Run from the repository root:

```bash
python3 tools/scripts/scope-guard.py <target> --host <host> --action scan
python3 tools/scripts/scope-guard.py <target> --url <https://host/path> --action validate
```

The tool prints JSON with `allowed`, `reason` and `matchedRule`, and exits `0`
when allowed, `1` when denied. A denial stops the command: do not probe, do not
widen the scope, do not retry against a different host.

`scope-guard.py` reads `programs/<target>/scope.json`, whose shape is:

```json
{
  "defaultActions": ["recon", "scan", "validate", "report"],
  "inScope": [{"type": "host", "pattern": "api.example.com", "actions": ["scan", "validate"]}],
  "outOfScope": [{"type": "host", "pattern": "*.example.com", "actions": ["scan"]}]
}
```

`type` is `host`, `url` or `path`. `pattern` is a literal or a `fnmatch`
pattern. `actions` is optional; when omitted the rule applies to every action.

## Step 2 — Import a program scope (optional, advisory only)

The import tools only *propose* scope. They never fetch, never write a policy,
and never grant permission. Every record needs human review.

```bash
# HackerOne scope export (JSON)
python3 tools/scripts/scope-import-proposal.py path/to/hackerone-scope.json

# Bugcrowd program record (JSON)
python3 tools/scripts/bugcrowd-scope-proposal.py path/to/bugcrowd-program.json

# Scope pasted as free text
python3 tools/scripts/text-scope-proposal.py path/to/scope.txt
```

Each prints JSON on stdout with the original records preserved plus a
`manual_review` label (`eligible inclusion`, `exclusion`, `manual review`).
Labels are advisory: an eligible inclusion is **not** executable permission, and
overlapping or conflicting entries always require a human decision.

The text variant reproduces the whole input on stdout and may contain secrets:
redirect it to a file you protect, never paste it into a shared channel.

## Step 3 — Record the decision

After human review, write the accepted rules into `programs/<target>/scope.json`
in the shape shown above, then re-run Step 1 to confirm the gate agrees.

Log the outcome locally:

```bash
python3 tools/scripts/log-event.py <target> scope scope-check success "asset checked against programs/<target>/scope.json"
```

## Hard rules

- Stay inside the authorized scope; the gate is the only source of truth.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission.
- Prefer a minimal proof plus an explicit stop condition.

## Output

A JSON gate decision per asset, an optional advisory scope proposal, and a
local event record in `programs/<target>/activity/events.jsonl`. No network
requests, no policy writes.
