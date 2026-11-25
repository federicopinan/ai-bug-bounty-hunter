# Bugcrowd scope review proposal

Run the standalone tool on a local bounty-targets-data program record:

```sh
python3 tools/scripts/bugcrowd-scope-proposal.py path/to/program.json
```

The JSON must contain a `targets` object with `in_scope` and `out_of_scope` arrays. Each record must have a nonempty string `type` and at least one nonempty string `target` or `uri`. Both values, including conflicts, are preserved. Other program, target-container, and record metadata are preserved in `program`; `records` contains each original record, its `source_side`, and `manual_review` classification.

Output is advisory JSON on stdout, not an executable policy or permission to test. Review every entry against the current program rules. Invalid input, including duplicate JSON object keys at any depth, produces an error on stderr and no proposal on stdout. The tool reads only the supplied local file and makes no network requests or file writes.

The input format follows the synthetic Bugcrowd fixture in Claude-BugHunter's `tests/test_scope_import.py` (MIT licensed code).
