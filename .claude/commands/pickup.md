---
name: pickup
description: "Usage: /pickup <target> — resume a previous engagement on a target from the local files under the repository working tree."
---

# /pickup

Pick up where the engagement on a target stopped, using only what is stored
in this repository.

## Where the destination keeps state

The destination persists engagement state as **local files under the
repository working tree**. There is no daemon, no background service and no
shared memory store. The relevant files are:

- `programs/<target>/activity/events.jsonl` — the activity log
- `programs/<target>/recon/<timestamp>/` — recon artifacts
- `programs/<target>/vulns/` — finding drafts and evidence vaults
- `programs/<target>/vulns/poc/<finding_id>/` — per-finding evidence vault
- `reports/<target>-<finding_id>.md` — generated report drafts

## When to Use

- The operator returns to a target after a break.
- The operator asks "where were we?".
- Before resuming a hunt, to avoid repeating work already done.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| state file | Optional path to a local engagement state file (see Step 4) |

## Step 1 — Check what exists

```bash
ls -la programs/<target>/ 2>/dev/null
ls -1 programs/<target>/recon/ 2>/dev/null
ls -1 programs/<target>/vulns/ 2>/dev/null
```

If `programs/<target>/` does not exist, say so and stop: there is nothing to
resume, and the next step is `/recon <target>`.

## Step 2 — Read the activity log

```bash
tail -n 40 programs/<target>/activity/events.jsonl
```

Each line is one JSON event with the phase, action, status and message. This
is the closest thing the destination has to a hunt history: it records what was
attempted, not what was proven.

## Step 3 — Read the latest recon and the drafts

```bash
ls -1t programs/<target>/recon/ | head -1
cat programs/<target>/recon/<timestamp>/tech-stack.txt
ls -1 programs/<target>/vulns/
```

For each finding draft, check whether the evidence vault is complete:

```bash
ls -1 programs/<target>/vulns/poc/<finding_id>/
python3 tools/scripts/build-report.py <target> <finding_id> --stdout --strict
```

`--strict` fails when metadata, reproduction text, impact text or evidence
files are missing, which is exactly the "where were we" signal.

## Step 4 — Cross-reference an explicit state file (optional)

If the operator supplies a local state file in the Claude-BugHunter engine
format (keys of the form `url|param|vuln_class`):

```bash
python3 tools/scripts/resume_preview.py path/to/state.json
python3 tools/scripts/coverage_preview.py path/to/state.json
```

Both read the file only. They list items not recorded as tested and count
blocked or unassessed classified surface items. They do not hunt, do not
change state and do not establish scope or authorization; recorded testing is
not independently verified coverage. Credentials are redacted on a best-effort
basis, so treat input and output as sensitive.

## Step 5 — Propose the next step

Report: what was tested, what is unfinished, which drafts are incomplete, and
the single next action to take. Do not start hunting automatically; the
operator decides.

## Hard rules

- One authorized target only; never widen scope on resume.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission.
- Prefer a minimal proof plus an explicit stop condition.

## Output

A resume summary: recent activity, latest recon artifacts, draft and vault
status, and the proposed next step. Nothing is written and nothing is probed.
