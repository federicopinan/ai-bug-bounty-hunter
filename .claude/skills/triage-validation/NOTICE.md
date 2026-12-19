# Claude-BugHunter attribution

`SKILL.md` is adapted from the original `skills/triage-validation/SKILL.md` in
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter). The project author is
ElementalSoul. The source MIT license states: Copyright (c) 2026 Sachin Sharma.

This skill is additionally based on `shuvonsec/claude-bug-bounty` (MIT), which the upstream
repository lists as the vendored origin of this skill.

The source documents conflict: the repository's `LICENSE` states MIT, while its `LICENSE-CONTENT`
states [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/).
This notice preserves both references without resolving which license governs this skill. The full
source MIT copyright, permission, and warranty notice is reproduced in the repository-root
`THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE`. The CC BY 4.0 license includes a disclaimer of warranties
and limitation of liability; see the linked license for its terms.

The adaptation condenses and reorganizes the original and makes scope, authorization, data
minimization and evidence expectations explicit. Unsafe techniques were removed: data exfiltration
channels, out-of-band callbacks to third-party infrastructure, credential capture outside the
operator's own test accounts, and destructive or persistent changes. No endorsement by the source
authors is implied.
