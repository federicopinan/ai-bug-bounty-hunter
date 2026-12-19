---
name: intel
description: "Usage: /intel <target> — derive actionable intelligence for one target from local recon artifacts: technology, uncovered parameters, and untested classes."
---

# /intel

Produce an actionable intelligence brief for a target from artifacts that are
already on disk. This command is offline by design: it works with whatever
`recon.sh` and the manifest already collected.

## When to Use

- After a recon run, to decide what deserves a manual pass.
- When the operator asks "what is exposed here?".
- Before a hunt, to turn raw endpoints into a prioritized list.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| state file | Optional path to a local engagement state file (see Step 5) |

## Step 1 — Gate the target

```bash
python3 tools/scripts/scope-guard.py <target> --host <target> --action scan
```

## Step 2 — Read the technology footprint

```bash
cat programs/<target>/recon/<timestamp>/tech-stack.txt
```

For each technology that is present, ask the local mapper which upstream
methods exist for it:

```bash
python3 tools/scripts/hunt_skill_map.py xss --technology React
python3 tools/scripts/hunt_skill_map.py ssrf --technology Express
```

`suggested` names upstream skills; `available` names only the ones that
resolve under `.claude/skills/`. Availability is a local fact, not a
recommendation, and it changes after any skill change.

## Step 3 — Extract and rank candidate parameters

Pull the parameter names out of the collected endpoints and classify them:

```bash
python3 tools/scripts/param_classes.py <candidate-params>
python3 tools/scripts/param_classes.py --names
```

Names listed by `--names` are inert tracking and cache parameters: skip them.
The classification depends on the parameter name alone and never probes.

## Step 4 — Find the unreviewed surface

```bash
python3 tools/scripts/surface_manifest.py programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/arsenal_map.py programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/classify_endpoints.py < programs/<target>/recon/<timestamp>/endpoints.txt
```

Rows without a mapped class, and classes present on the surface but absent
from the local method list, are the interesting part of the brief.

## Step 5 — Cross-reference what was already tested

If the operator has a local state file in the Claude-BugHunter engine format
(keys of the form `url|param|vuln_class`):

```bash
python3 tools/scripts/resume_preview.py path/to/state.json
python3 tools/scripts/coverage_preview.py path/to/state.json
```

Both read the file only and print a summary. They do not hunt, do not change
state, and do not establish scope or authorization. Recorded testing is not
independently verified coverage. Credentials are redacted on a best-effort
basis: treat the input and the output as sensitive.

If no state file exists, use the local activity log instead:

```bash
tail -n 50 programs/<target>/activity/events.jsonl
```

## Output

A short brief: technology footprint, ranked parameters, unreviewed surface
rows, classes without a local method, and the endpoints already exercised.
All of it is derived from local files; no external lookup is performed.

## Hard rules

- One authorized target only; never look up or scan third-party infrastructure.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission.
- Prefer a minimal proof plus an explicit stop condition.
