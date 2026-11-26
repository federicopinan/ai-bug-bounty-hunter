# Offline manifest skill advisory

```sh
python3 -B tools/scripts/arsenal_map.py path/to/manifest.json
```

Reads an explicit local schema 1.0 surface manifest and emits JSON only after the entire input validates. Rows retain the viewer's stable priority ordering. Each supplied class is trimmed, lowercased and mapped once per row in first-seen order. An absent `bug_classes` yields `null` mappings; an empty list yields `[]`. `unmapped` means no upstream mapping, while `mapped-but-unavailable` means mapped skills could not be verified locally; `mapped` does not imply every suggestion is available. Availability may change.

This is an unverified advisory, not authorization or findings. Text redaction is best effort and **cannot guarantee all secrets are found**; inspect output before sharing. No parameters or technologies are inferred. The tool does not execute skills, probe, call models, access the network, install anything, or write files.

The mapping reuses `hunt_skill_map.py`, adapted from `Claude-BugHunter/engine/skill_map.py` under the source repository root MIT `LICENSE`; the full license and copyright notice are reproduced in [hunt_skill_map.md](hunt_skill_map.md).
