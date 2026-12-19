# Skill adaptation contract (Claude-BugHunter -> ai-bug-bounty-hunter)

Every worker that adapts upstream skills MUST follow this contract exactly, so that all
adapted skills look and behave the same in the destination repo.

## Source

- Upstream repo: `/home/federico/Documents/ai-agents/Claude-BugHunter/skills/<skill>/SKILL.md`
- Destination: `/home/federico/Documents/ai-agents/ai-bug-bounty-hunter/.claude/skills/<skill>/`
- Upstream licence: MIT (root `LICENSE`, "Copyright (c) 2026 Sachin Sharma"). The upstream
  `LICENSE-CONTENT` states CC BY 4.0 and `docs/credits.md` lists some content as vendored from
  `shuvonsec/claude-bug-bounty` (MIT) and some as community PRs. The conflict is NOT resolved by
  this contract: every adapted skill keeps the same NOTICE wording and states the ambiguity.

## Required files per adapted skill

1. `.claude/skills/<skill>/SKILL.md`
2. `.claude/skills/<skill>/NOTICE.md`

No other files, no nested directories, no scripts.

## SKILL.md format

```markdown
---
name: <skill>
description: "Trigger: <when a human should invoke this skill>. <what it does and its boundary>."
---

## Activation Contract

<2-4 sentences: when to use, what it produces, what it must not do.>

## Hard Rules

- <authorized scope only: only assets and techniques covered by the engagement or program>
- <no exfiltration, no data extraction, no third-party callbacks>
- <no credential capture beyond the operator's own test accounts>
- <no denial-of-service, no destructive or state-changing actions without explicit permission>
- <synthetic markers, minimum necessary proof, stop conditions>
- <no tool installation, no third-party services, no pivoting to other hosts>

## <Work sections>

<condensed content from the upstream skill, reorganized. Keep detection signals, request
patterns, payload shapes, false-positive notes, and validation steps. Drop everything listed
under "Removed content" below.>

## Validation

<how to confirm a finding, and what counts as proof in this repo: evidence under the
program folder, scope check with tools/scripts/scope-guard.py, report via build-report.py.>
```

Validator requirements (`tools/validate-skills.py .claude/skills/`):
- frontmatter with `name` and `description`
- `name` equals the directory name
- description at least 30 characters and contains a `Trigger:` hint
- every relative link in the body resolves inside the skill folder
- do not reference files that do not exist (no `references/` links unless the file exists)

## Removed content (mandatory)

Do not carry over upstream text that instructs or depends on any of the following. Replace it
with a short "detect only, do not extract" instruction or delete the section:

- exfiltrating data to an attacker-controlled host (AWS RUM/DNS/HTTP beacons, dangling markup
  callbacks, CSS/`background-image` callbacks, webhook or markdown-image exfiltration, DNS
  tunneling for data transfer)
- out-of-band (OOB) interaction with any third-party or external service; the destination repo
  runs offline and must not contact attacker or collaborator infrastructure
- capturing, storing or replaying credentials that are not the operator's own test accounts
  (cloud instance metadata credential retrieval, kubeconfig harvesting, `/proc` credential
  reads, `~/.aws` reading, session-cookie theft from other users)
- uploading webshells, implants, persistence or any write that changes the target beyond a
  minimal proof; never plant files or create accounts
- denial-of-service, resource exhaustion, ransomware-like or destructive payloads
- mass scanning, spraying across unrelated targets, or using the target as a pivot to third
  parties
- instructions to run unavailable tools as if they were installed; upstream mentions tools like
  `nuclei`, `sqlmap`, `httpx`, `subfinder`, `Burp`, `jwt_tool`, `inql`, `zizmor`, `evil-pdf`,
  `psql`, `redis-cli`, `kubectl`. Reference them as optional tooling the operator may already
  have; never install, download or invoke them from this repo, and never assume they exist.

## Length and tone

- Target 60-200 lines per SKILL.md. Longer upstream skills are condensed: keep the decision
  content, drop narration, drop duplicated payload tables that the destination already has.
- Keep the upstream domain vocabulary (vulnerability class names, CWE names, header names) but
  write the guidance in the destination's voice: imperative, scope-first, evidence-driven.
- Never claim a vulnerability is confirmed without a reproducible proof the operator can show.

## NOTICE.md wording

Use this template, replacing only the skill name and the upstream path:

```markdown
# Claude-BugHunter attribution

`SKILL.md` is adapted from the original `skills/<skill>/SKILL.md` in
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter). The project author is
ElementalSoul. The source MIT license states: Copyright (c) 2026 Sachin Sharma.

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
```

If the upstream skill is one of the eight vendored from `shuvonsec/claude-bug-bounty`, add one
sentence after the first paragraph:

```
This skill is additionally based on `shuvonsec/claude-bug-bounty` (MIT), which the upstream
repository lists as the vendored origin of this skill.
```

## Definition of done for a batch

- `python3 -B tools/validate-skills.py .claude/skills/` reports no error for the new skills
- every new skill has a NOTICE.md with the wording above
- no upstream instruction that violates "Removed content" survives in the adapted text
- no file outside the allowed edit surfaces is modified
- the worker reports the list of skills it adapted and any upstream content it deliberately
  dropped, with the reason
