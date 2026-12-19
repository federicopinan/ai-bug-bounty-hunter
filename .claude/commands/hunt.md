---
name: hunt
description: "Usage: /hunt <target> — run the vulnerability hunting pass for one authorized target: rank parameters, map attack classes to skills, and execute bounded checks."
---

# /hunt

Active hunting for a single authorized target. The dispatcher picks the
highest-yield attack classes for the surface that was already mapped, then
hands each class to the matching local method.

## When to Use

- `/recon` produced a surface manifest and you want to test it.
- You already know the vulnerability class you want to hunt (for example
  `idor`, `sqli`, `xss`, `ssrf`).
- You want a bounded automated pass before manual work.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| `--vuln-class <class>` | Optional. Hunt only this class and skip the ranking step |
| `--quick` | Optional. Manual checks only, no automated nuclei pass |

## Step 1 — Gate the target

```bash
python3 tools/scripts/scope-guard.py <target> --host <target> --action scan
```

A denial ends the command.

## Step 2 — Rank the surface (skip with `--vuln-class`)

```bash
python3 tools/scripts/classify_endpoints.py < programs/<target>/recon/<timestamp>/endpoints.txt
python3 tools/scripts/arsenal_map.py programs/<target>/recon/<timestamp>/manifest.json
```

Both are offline heuristics. They rank candidates; they do not confirm a
vulnerability and they do not assess authorization.

## Step 3 — Rank the parameters

Extract the parameter names from the collected endpoints and classify them:

```bash
python3 tools/scripts/param_classes.py redirect next id file q
python3 tools/scripts/param_classes.py --names   # inert tracking names to ignore
```

Output is JSON Lines: `param`, ranked `classes` (at most three) and `noise`.
The classification depends on the parameter name alone. Nothing is probed.

Class vocabulary: `open-redirect`, `ssrf`, `lfi`, `idor`, `sqli`, `xss`,
`auth-bypass`, `mfa`, `brute-force`, `captcha-bypass`, `forgot-password`,
`ato`, `jwt-crypto`, `websocket`.

## Step 4 — Map each class to the local method

```bash
python3 tools/scripts/hunt_skill_map.py idor --technology Express
python3 tools/scripts/hunt_skill_map.py ssrf
```

`suggested` lists upstream skill names. `available` lists only the skills that
actually resolve under `.claude/skills/`. A `mapped` result can still have
missing suggestions, and a mapped skill is not an authorization to run it.
Read the skill content and confirm the technique against the program's rules
before using it.

Local playbooks worth reading before each class: `methodology/idor-bola-playbook.md`,
`methodology/auth-matrix.md`, `methodology/api-testing-playbook.md`,
`methodology/account-takeover-playbook.md`, `methodology/business-logic-playbook.md`,
`rules/hunting.md`.

## Step 5 — Bounded automated pass

```bash
SKIP_INTERACTIVE=1 tools/scripts/hunt.sh <target>
```

`hunt.sh` confirms scope interactively unless `SKIP_INTERACTIVE=1` is set, and
skips phases with `SKIP_NUCLEI=1`, `SKIP_HEADERS=1`, `SKIP_COMMON_FILES=1`.
Results are written to `programs/<target>/vulns/scan-results-<timestamp>.md`.

## Step 6 — Record what you did

```bash
python3 tools/scripts/log-event.py <target> hunt <technique> success "what was checked and what was observed"
```

The record is a plain local file under `programs/<target>/activity/events.jsonl`.
There is no daemon and no background service.

## Hard rules

- One authorized target only. No spraying across hosts, no third-party infrastructure.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission.
- Prefer a minimal proof plus an explicit stop condition: confirm one hypothesis, then stop.

## Output

Classified surface, ranked parameters, a class-to-method map, an optional scan
report under `programs/<target>/vulns/`, and local activity records.
