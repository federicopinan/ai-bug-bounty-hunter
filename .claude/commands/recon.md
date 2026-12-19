---
name: recon
description: "Usage: /recon <target> — map one authorized target: subdomain and live-host discovery, tech detection, endpoint collection, and an offline attack-surface manifest."
---

# /recon

Map a single authorized target and produce a local, ranked attack surface.
Everything runs against one target that the operator is authorized to test.

## When to Use

- Starting a new engagement, or refreshing an old one.
- After a program publishes new subdomains or endpoints.
- Before `/hunt`, to know which hosts and paths exist.

## Inputs

| Input | Meaning |
|---|---|
| `target` | Engagement identifier, matching `programs/<target>/` |
| Optional | `SKIP_NMAP=1 SKIP_FFUF=1` style phase skips (see Step 3) |

## Step 1 — Gate the target

```bash
python3 tools/scripts/scope-guard.py <target> --host <target> --action recon
```

A denial ends the command. Do not substitute another host.

## Step 2 — Check the local toolchain

```bash
tools/scripts/check-env.sh
```

The checker is read-only: it reports missing tools and prints the install
command for review. It never installs anything. Missing tools mean the
corresponding recon phase is skipped, not that you install software.

## Step 3 — Run the recon pipeline

```bash
tools/scripts/recon.sh <target>
```

Phases can be skipped individually with environment variables:

| Variable | Effect |
|---|---|
| `SKIP_SUBDOMAINS=1` | Skip subfinder + amass |
| `SKIP_HTTPX=1` | Skip live-host resolution |
| `SKIP_NMAP=1` | Skip the port scan |
| `SKIP_TECH=1` | Skip tech detection |
| `SKIP_FFUF=1` | Skip directory brute force |

Output lands in `programs/<target>/recon/<timestamp>/`:

- `subdomains.txt` — unique subdomain list
- `live-hosts.txt` — hosts answering 2xx/3xx
- `ports.txt` — open ports
- `tech-stack.txt` — detected technologies
- `endpoints.txt` — brute-force results, one `STATUS URL` per line

## Step 4 — Build and view the surface manifest

```bash
python3 tools/scripts/generate_surface_manifest.py <target> programs/<target>/recon/<timestamp>/endpoints.txt > programs/<target>/recon/<timestamp>/manifest.json
python3 tools/scripts/surface_manifest.py programs/<target>/recon/<timestamp>/manifest.json
```

The generator groups hosts case-insensitively and ranks them deterministically.
The viewer redacts recognizable credentials, but redaction is best effort and
cannot guarantee every secret is found: treat the raw manifest as sensitive
and inspect it before sharing.

`subdomains` and `live` in the manifest count only distinct URL hosts seen in
the supplied `endpoints.txt`. They are not a complete enumeration and imply no
authorization.

## Step 5 — Classify endpoints and map skills

```bash
python3 tools/scripts/classify_endpoints.py < programs/<target>/recon/<timestamp>/endpoints.txt
python3 tools/scripts/arsenal_map.py programs/<target>/recon/<timestamp>/manifest.json
```

The classifier prints one JSON object per endpoint line (`status`, `url`,
`classes`). These are keyword heuristics, not findings, and they do not check
scope, authorization or reachability.

## Hard rules

- One authorized target only. Do not enumerate or scan third-party infrastructure.
- Never send captured data to third-party hosts or any external service.
- Never capture credentials outside the operator's own test accounts.
- No DoS, load, or destructive action without explicit permission; recon is bounded by design.
- Prefer a minimal proof plus an explicit stop condition.

## Output

`programs/<target>/recon/<timestamp>/` with the raw artifacts and
`manifest.json`, plus the classified endpoint list on stdout.
