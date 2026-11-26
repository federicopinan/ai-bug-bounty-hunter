# Offline coverage preview

Run `python3 -B tools/scripts/coverage_preview.py /path/to/state.json` to count blocked and unassessed classified surface items from a local Claude-BugHunter engine state. The input is read only; output is a summary without URLs or notes. A unique host/class may use a legacy coverage record, but a shared host/class cannot establish individual item coverage.

Counts reflect only recorded, classified items. Empty or incomplete surface data and recorded verdicts are not proof of complete coverage, findings, or authorization. The preview does not probe targets, run a hunt, or write or submit a report.

To append these engagement-wide counts to a finding draft, pass `--coverage-state /path/to/state.json` to `tools/scripts/build-report.sh` (optionally with `--stdout`). Invalid coverage input stops report generation without overwriting an existing report. The section is unverified and does not identify findings.

Adapted from `engine/closure.py` in Claude-BugHunter. See `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` for the source MIT license.
