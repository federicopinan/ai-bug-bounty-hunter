---
name: autopilot
description: "Usage: /autopilot <target> — run the full local engagement loop: scope gate, recon, surface ranking, hunt, validation, and report draft, with explicit checkpoints."
---

# /autopilot

Run the whole engagement loop for one authorized target, with deterministic
scope safety and explicit checkpoints between phases.

## When to Use

- The operator wants the standard sequence run end to end for a target.
- The operator wants the same loop but with fewer interruptions.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| `--paranoid` | Default. Confirm with the operator before every phase |
| `--normal` | Run continuously, stop after validation for operator review |
| `--quick` | Manual checks only: skip the automated nuclei pass in `hunt.sh` |

## The loop

```
scope gate -> recon -> surface ranking -> hunt -> validate -> report draft
```

Each phase is a separate step with its own gate. If a phase fails, stop and
report; do not continue with partial data.

## Step 1 — Scope gate

```bash
python3 tools/scripts/scope-guard.py <target> --host <target> --action recon
```

Denial ends the run. Scope is not widened automatically.

## Step 2 — Recon

```bash
tools/scripts/check-env.sh
tools/scripts/recon.sh <target>
```

Output: `programs/<target>/recon/<timestamp>/` with `subdomains.txt`,
`live-hosts.txt`, `ports.txt`, `tech-stack.txt` and `endpoints.txt`.

## Step 3 — Surface ranking

```bash
python3 tools/scripts/generate_surface_manifest.py <target> programs/<target>/recon/<timestamp>/endpoints.txt > programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/surface_manifest.py programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/arsenal_map.py programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/classify_endpoints.py < programs/<target>/recon/<timestamp>/endpoints.txt
```

All of these are offline and advisory. The manifest counts only the hosts seen
in the supplied endpoints file.

## Step 4 — Hunt

```bash
python3 tools/scripts/param_classes.py <candidate-params>
python3 tools/scripts/hunt_skill_map.py <class> --technology <tech>
SKIP_INTERACTIVE=1 tools/scripts/hunt.sh <target>   # omit under --quick
```

`--paranoid` pauses here for operator confirmation before any active request.

## Step 5 — Validate

```bash
python3 tools/scripts/scope-guard.py <target> --url <finding-url> --action validate
python3 tools/scripts/triage_signals.py programs/<target>/vulns/<finding-draft>.md
```

A candidate that fails the gate or the triage signals does not go to the report.

## Step 6 — Report draft

```bash
python3 tools/scripts/build-report.py <target> <finding_id> --strict --stdout
```

The draft lands in `reports/<target>-<finding_id>.md` and only summarises what
the evidence vault proves. `--strict` fails when metadata, reproduction text,
impact text or evidence files are missing.

## Checkpoints

- `--paranoid`: ask before every phase.
- `--normal`: run straight through validation, then stop for operator review.
- `--quick`: skip the automated scan; manual checks only.

Under every mode the report step still requires the operator to approve the
final wording, and the draft is never submitted by this command.

## State

The destination persists state as local files under the repository working
tree: `programs/<target>/activity/events.jsonl` for the activity log,
`programs/<target>/recon/<timestamp>/` for recon artifacts,
`programs/<target>/vulns/` for drafts and evidence vaults, and `reports/` for
report drafts. There is no daemon, no background service and no shared
service: every step reads and writes plain files in this repository.

## Hard rules

- One authorized target per run. Never widen scope automatically.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission.
- Prefer a minimal proof plus an explicit stop condition.

## Output

Recon artifacts and manifest under `programs/<target>/recon/`, activity records
under `programs/<target>/activity/`, and a report draft under `reports/`.
