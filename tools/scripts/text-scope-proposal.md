# Offline text scope proposal

Run `python3 -B tools/scripts/text-scope-proposal.py <local-file>` on a UTF-8 text file. The command reads locally and prints JSON; it makes no network requests or file changes.

**Stdout reproduces the entire input and may contain secrets.** Protect or redirect it appropriately. The output is not authorization and must not be used as executable scope rules or permissions. Every candidate requires manual review against the authoritative program policy.

`input_text` preserves the original text, including line endings. `lines` preserves each line's text and 1-based line number. `section_hint` is only a best-effort hint; `candidate` identifies possible entries, and `manual_review` flags them for human assessment. Unknown text remains in the output. Lists and tables are recognized only partially: headings, ambiguous entries, policy details, and other formats may be missed or misclassified. A non-scope heading ends the current section when recognized; review the complete original text, not only the candidates.

This advisory tool is inspired by the pasted-text scope parser in `Claude-BugHunter/cbh/scope_import.py` and its `Claude-BugHunter/tests/test_scope_import.py` examples. Claude-BugHunter's root MIT license notice applies to its source; retain that notice when distributing source-derived material. This tool does not invoke the upstream importer or generate its rules.
