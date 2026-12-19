---
name: surface
description: "Usage: /surface <target> — show the ranked attack surface for one target from its local manifest, with bug classes and the matching local method per row."
---

# /surface

Show the prioritized attack surface for a target, computed from local artifacts
only.

## When to Use

- After `/recon`, to decide where to hunt first.
- When the operator asks what is exposed on a target.
- Before `/hunt`, to see which classes are worth a manual pass.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| manifest path | Optional. Defaults to the newest `programs/<target>/recon/*/manifest.json` |

## Step 1 — Gate the target

```bash
python3 tools/scripts/scope-guard.py <target> --host <target> --action scan
```

## Step 2 — Build the manifest (if missing)

```bash
python3 tools/scripts/generate_surface_manifest.py <target> programs/<target>/recon/<timestamp>/endpoints.txt > programs/<target>/recon/<timestamp>/manifest.json
```

The generator needs a `STATUS URL` per line file, the format `recon.sh` writes
into `endpoints.txt`. An empty file is valid and yields an empty manifest.

## Step 3 — View the ranked surface

```bash
python3 tools/scripts/surface_manifest.py programs/<target>/recon/<timestamp>/manifest.json
```

The viewer validates the whole input before printing, groups rows into P1,
P2 and KILL, and redacts recognizable credentials in URLs, query values and
surface text. Redaction is best effort and cannot guarantee every secret is
found, so inspect the raw manifest yourself before sharing it. The `secrets`
and `identity_fabric` sections are not displayed.

Counts in the manifest reflect only the hosts observed in the supplied
endpoints file. They are unverified advisory data, not authorization.

## Step 4 — Map each row to a bug class and a local method

```bash
python3 tools/scripts/arsenal_map.py programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/hunt_skill_map.py idor --technology Express
python3 tools/scripts/param_classes.py redirect next id
```

`arsenal_map.py` maps each manifest row to upstream bug classes. `mapped`
means an upstream mapping exists; `mapped-but-unavailable` means the mapped
skills could not be verified locally; `unmapped` means no upstream mapping.
None of these states authorizes anything, and none of them installs a skill.

## Output

A ranked surface listing (P1 / P2 / KILL), a per-row class mapping, and a
class-to-method lookup. Everything is computed from local files; no network
request is made.
