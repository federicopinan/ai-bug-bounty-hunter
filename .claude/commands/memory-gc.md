---
name: memory-gc
description: "Usage: /memory-gc — inspect and rotate the engagement state files kept under the repository working tree so they do not grow without bound."
---

# /memory-gc

Inspect or rotate the local state files that an engagement writes into the
repository working tree.

## Where the destination keeps state

The destination has **no** external memory service, no daemon and no
background worker. Everything an engagement persists is a plain file inside
this repository:

| Path | Content | Written by |
|---|---|---|
| `programs/<target>/activity/events.jsonl` | Activity log, one JSON event per line | `tools/scripts/log-event.py` |
| `programs/<target>/recon/<timestamp>/` | Recon artifacts, including `ffuf.json` | `tools/scripts/recon.sh` |
| `programs/<target>/vulns/` | Finding drafts and evidence vaults | `tools/scripts/new-finding.sh`, `tools/scripts/evidence-vault.py` |
| `reports/` | Generated report drafts | `tools/scripts/build-report.py` |

This command only inspects, rotates and purges **those repository files**. It
never touches paths outside the repository and never starts a process.

## When to Use

- The activity log or a recon directory grew large and slows the tooling.
- Before archiving an engagement, to drop rotated backups.
- Periodically, to confirm what state the repository is carrying.

## Usage

```
/memory-gc                       # report only
/memory-gc --rotate              # rotate files above the cap (default 10 MB)
/memory-gc --rotate --max-mb 5   # custom cap
/memory-gc --purge-backups       # delete the rotated .1/.2/.3 backups
```

## Step 1 — Report

```bash
find programs reports -type f \( -name '*.jsonl' -o -name '*.json' -o -name '*.md' \) -printf '%s\t%p\n' 2>/dev/null | sort -rn | head -40
```

Convert to megabytes for readability:

```bash
find programs -type f -name '*.jsonl' -printf '%s\t%p\n' | sort -rn | awk '{printf "%.2f MB\t%s\n", $1/1048576, $2}'
```

## Step 2 — Rotate

Rotation keeps the current file plus three backups (`<file>.1` newest,
`<file>.3` oldest). Run this from the repository root, after the operator has
confirmed the cap:

```bash
MAX_MB=10
find programs -type f -name '*.jsonl' -size +${MAX_MB}M -print0 |
while IFS= read -r -d '' f; do
  [ -f "$f.3" ] && mv "$f.3" "$f.4"
  [ -f "$f.2" ] && mv "$f.2" "$f.3"
  [ -f "$f.1" ] && mv "$f.1" "$f.2"
  mv "$f" "$f.1"
done
```

The writer appends to the original path, so the next run recreates
`events.jsonl` and the rotated copy keeps the previous contents. Confirm the
cap with the operator before rotating: rotation deletes nothing, but it does
move the file the tooling appends to.

## Step 3 — Purge backups

Purging deletes data. Ask the operator for explicit confirmation first, then:

```bash
find programs reports -type f \( -name '*.jsonl.[1-9]' -o -name '*.json.[1-9]' \) -print
# after the operator confirms the exact list:
find programs reports -type f \( -name '*.jsonl.[1-9]' -o -name '*.json.[1-9]' \) -delete
```

## Hard rules

- Only operate on files inside the repository working tree.
- Never purge, rotate or delete anything without the operator's explicit confirmation.
- Never send captured data to third-party hosts or any external service.
- Prefer a minimal proof plus an explicit stop condition: report first, act second.

## Output

A size report of the local state files, and (only when asked) rotated backups
next to the original files. No daemon is started and no service is installed.
