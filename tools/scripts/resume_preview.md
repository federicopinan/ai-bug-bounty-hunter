# Offline engagement resume preview

Run `python3 -B tools/scripts/resume_preview.py /path/to/state.json` with an explicitly supplied Claude-BugHunter engine state file. The JSON output shows items not recorded as tested, ordered by descending recorded priority. This is a preview only: it does not run a hunt, change state, establish scope or grant authorization. Recorded testing is not independently verified coverage.

The preview uses the source key `url|param|vuln_class`. Ambiguous keys, duplicate surface items, malformed records and invalid priorities are rejected. The input is never changed. Recognizable credentials are redacted on a best-effort basis; unknown secrets and sensitive paths may remain, and distinct items may look identical after redaction. Treat input and output as sensitive.

Adapted from `engine/state.py` in Claude-BugHunter. See `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` for the source MIT license.
