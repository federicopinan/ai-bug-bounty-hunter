# Offline surface manifest viewer

Run `python3 -B tools/scripts/surface_manifest.py path/to/manifest.json` with an explicit local Claude-BugHunter `cbh recon` schema 1.0 JSON file. The viewer reads the file only and prints deterministic JSON after validating the complete input. It does not execute probes, contact the network, run other programs, or change files.

The target, source counts and ranked surface are **unverified advisory data**, not authorization, scope policy or findings. Counts require nonnegative integer `subdomains` and `live`; `resolved` is optional and remains omitted when absent. An optional string `description` is displayed as redacted `counts_context` to explain limitations such as partial endpoint-derived host counts; when absent, `counts_context` is omitted. A non-string `description` is rejected. Rows are grouped P1, P2, then KILL, preserving their source order within each group. The `secrets` and `identity_fabric` sections are not displayed. URL userinfo, common credential query values, Bearer tokens and recognizable credential assignments in surface text are redacted. Detection cannot guarantee all secrets are found: inspect the input and output before displaying or sharing either.

Invalid JSON, duplicate keys, unsupported versions, invalid required fields, unsupported priorities and unrecognized row fields are rejected with no JSON output. Unrecognized row fields are rejected rather than silently discarded.

## Attribution

The manifest shape and priority ordering derive from Claude-BugHunter's `cbh/cli.py`, distributed under the MIT license. See the repository-root `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` for its license notice.
