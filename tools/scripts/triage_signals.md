# Offline triage signals

Run `python tools/scripts/triage_signals.py finding.md`. The input must be readable UTF-8; the tool reads it without modifying it and emits deterministic JSON to stdout. Errors go to stderr with a nonzero exit status and no JSON output. It makes no network requests and does not access the evidence vault or report builder when run directly.

To append the detection flags to a report draft, pass `--triage-finding /path/to/finding.md` to `tools/scripts/build-report.sh` (optionally with `--stdout`). The draft includes flags only, not matched text. An unreadable input stops report generation before an existing report is overwritten.

Each of the seven source questions includes matched text signals and a `detected` boolean. Q3 also exposes `scope_negated`: source-style scope disavowals suppress its detected flag but remain visible in `signals`. Q7 detects words associated with source never-submit categories; its detection is not a recommendation to submit or refrain from submitting.

**These are heuristics only**, not proof of scope, eligibility, evidence, accepted impact, authorization, or a submission decision. Keywords can appear in negated text, unrelated prose, or examples; a request-shaped string does not establish that a request was executed. Absence of a signal proves nothing. Manually assess the finding and program policy.

Adapted from the seven-question signals and scope-negation logic in `Claude-BugHunter/cbh/cli.py` and examples in `Claude-BugHunter/tests/test_triage.py`. The source MIT license notice is preserved in `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` at the project root.
