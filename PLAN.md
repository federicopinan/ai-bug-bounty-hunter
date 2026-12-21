# Plan: normalize URL paths in `scope-guard.py`

This is a planning document only. Implementation belongs on a later pass.

## Finding

`tools/scripts/scope-guard.py` matches `type: "path"` rules with
`fnmatch.fnmatchcase(path, pattern)` against the raw `urlparse(url).path`.
The matcher never percent-decodes, never folds case, never collapses slashes,
and never resolves `.` / `..`. Out-of-scope path rules such as `/admin` and
`/admin/*` can be bypassed by equivalent spellings of the same path.

Confirmed on current `master` (`a287588`) with a host-wide in-scope rule
`*.example.test` and out-of-scope path rules `/admin` plus `/admin/*`.
Canonical `https://api.example.test/admin` is denied. These candidates are
currently **allowed**:

| Candidate URL | Raw `urlparse` path | Why the deny missed |
| --- | --- | --- |
| `https://api.example.test/ADMIN` | `/ADMIN` | case-sensitive `fnmatchcase` |
| `https://api.example.test//admin` | `//admin` | repeated slash kept |
| `https://api.example.test/%61dmin` | `/%61dmin` | no percent-decode |
| `https://api.example.test/%2561dmin` | `/%2561dmin` | no iterative decode |
| `https://api.example.test/foo/../admin` | `/foo/../admin` | no dot-segment resolve |
| `https://api.example.test/./admin` | `/./admin` | no dot-segment resolve |
| `https://api.example.test/\admin` | `/\admin` | backslash kept |
| `https://api.example.test/%2fadmin` | `/%2fadmin` | encoded slash kept |
| `https://api.example.test/%5cadmin` | `/%5cadmin` | encoded backslash kept |
| `https://api.example.test/foo/%2e%2e/admin` | `/foo/%2e%2e/admin` | encoded dots kept |
| `https://api.example.test/admin%00` | `/admin%00` | NUL spelling kept |
| `https://api.example.test/%` | `/%` | malformed encoding kept |

A successful bypass is a scope-gate failure: automation can treat an excluded
path as allowed.

## Current behavior and line numbers

File: `tools/scripts/scope-guard.py` (201 lines).

Evaluation order in `evaluate` (lines 163-177):

1. Reject unsupported actions.
2. Load and schema-check `programs/{target}/scope.json`.
3. Take `parsed_path = urlparse(url).path or "/"` when a URL is present
   (line 167). Host-only checks pass `path=None`.
4. Deny on the first matching `outOfScope` rule (`first_out_of_scope_match`,
   lines 147-160). A matching exclusion without `actions` denies every action.
5. Otherwise allow on the first matching `inScope` rule whose actions include
   the requested action (`first_match`, lines 132-144).
6. Otherwise deny with `"no matching in-scope rule for host/url/action"`.

Path matching lives in `rule_matches` (lines 118-129):

```118:129:tools/scripts/scope-guard.py
def rule_matches(rule: dict[str, Any], *, host: str, url: str | None, path: str | None) -> bool:
    kind = rule.get("type", "host")
    pattern = rule.get("pattern")
    if not isinstance(kind, str) or not isinstance(pattern, str) or not pattern:
        return False
    if kind == "host":
        return fnmatch.fnmatchcase(host, pattern.lower())
    if kind == "url":
        return bool(url) and fnmatch.fnmatchcase(url, pattern)
    if kind == "path":
        return bool(path) and fnmatch.fnmatchcase(path, pattern)
    return False
```

Host rules already lowercase both sides (line 124). Path rules compare the
raw path and the raw pattern (line 128). URL rules compare the raw candidate
URL string (line 126) and are out of scope for this fix except where noted
under residual risks.

`normalize_url_host` (lines 82-99) already requires an absolute `http(s)` URL
and returns `parsed.path or "/"`. `main` discards that path (`url, host, _ = ...`,
line 191). `evaluate` parses the URL a second time (line 167). Empty URL path
becomes `/` in both places, so a path rule can match `/`. `bool(path)` is
therefore true for every URL candidate.

`urlparse` behavior that the fix must account for, observed on Python 3.12.3:

- Query and fragment are excluded from `.path`. Candidate URLs containing `?`
  are already rejected earlier because `normalize_url_host` treats `?` as a
  wildcard character (lines 84-85).
- A semicolon on the **last** segment is parsed as URL params, so
  `https://host/admin;jsessionid=x` currently yields path `/admin` and already
  matches `/admin`. A semicolon in a non-final segment stays in the path:
  `/foo;bar/admin`.
- Backslash in the path is preserved: `/\\admin`.

`posixpath.normpath` alone is not a sufficient canonicalizer:

- `normpath('//admin')` returns `'//admin'` (POSIX keeps a leading double slash).
- `normpath('/admin/')` returns `'/admin'` (trailing slash stripped).
- `normpath` does not decode `%2e`, `%2f`, or `%5c`, and does not fold case.
- `normpath('/admin/*')` leaves glob metacharacters intact, which is useful
  after other steps, but the leading-slash and trailing-slash cases still need
  explicit handling.

Existing path-rule regression coverage is in
`tools/tests/test_integration_scope_contract.py`:

- out-of-scope `/private/*` denies `https://api.example.test/private/item` for
  `scan` (lines 60-74)
- in-scope `/public/*` allows `https://api.example.test/public/item` (lines 76-83)

Those fixtures use already-canonical lowercase paths. They must keep passing.

## Adjacent path edge cases (document, do not expand scope)

Keep these current contracts unless a listed test requires a change:

- **Empty path.** `https://host` and `https://host/` both become `/`. Path rule
  `/` matches. Path rule `/admin` does not.
- **Query strings.** Any candidate URL containing `?` is rejected as a wildcard
  candidate. Do not start accepting query strings as part of this fix.
- **Last-segment semicolon params.** `urlparse` already drops them from `.path`.
  Leave that behavior. Do not strip `;...` from non-final segments for in-scope
  matching: `/public;x/item` must not start matching in-scope `/public/*`.
  Optional later hardening can strip matrix parameters only when evaluating
  **out-of-scope** path rules. That is not required to close the listed bypass
  vectors.
- **Host-only checks.** `--host` leaves `path=None`. Path rules continue to
  miss, which is existing behavior.
- **`type: "url"` rules.** Still matched against the raw URL. A URL exclusion
  `https://api.example.test/admin` can still miss `/ADMIN`. Record this as a
  residual risk. Do not rewrite URL matching in the same change unless a
  follow-up explicitly asks for it.
- **In-scope path canonicalization.** Apply the same candidate-path
  canonicalization before in-scope matching. `/public/%2e%2e/secret` must not
  keep matching in-scope `/public/*` after `..` resolution. Canonicalizing
  in-scope patterns with the same algorithm is required so `/Public/*` still
  matches `/public/item` after case folding. That is matching repair, not a
  new allow.

## Normalization algorithm

Add two helpers in `tools/scripts/scope-guard.py`:

- `canonicalize_url_path(path: str) -> str` for concrete candidate paths
- `canonicalize_path_pattern(pattern: str) -> str` for rule patterns

Both share decode / slash / dot / case steps. Pattern canonicalization must
preserve fnmatch metacharacters `*`, `?`, and `[...]`.

Use a bounded decode limit `MAX_PERCENT_DECODE_ROUNDS = 5`. Five rounds cover
the reported double encoding (`%2561` -> `%61` -> `a`) and one extra nest.
If the value is still changing after five successful rounds, fail closed.

### Shared percent-decode (candidates and patterns)

Operate on Unicode text. Do **not** use `unquote_plus`: `+` is a literal plus
in a path.

For each round, up to `MAX_PERCENT_DECODE_ROUNDS`:

1. Scan for `%`. Every `%` must be followed by exactly two hex digits
   (`[0-9A-Fa-f]{2}`). A trailing `%`, `%2`, `%GG`, or `%2G` is malformed.
2. Decode with `urllib.parse.unquote_to_bytes`, then decode those bytes as
   UTF-8 with `errors='strict'`. Invalid UTF-8 (`%c0%af`, `%ff`) is malformed.
3. If the decoded text equals the previous text, stop. The value is stable.
4. If a round still contains `%` after the limit, fail closed. Over-encoded
   input is ambiguous.

After decoding is stable:

5. Reject NUL (`\x00`, from `%00`) and other C0 controls plus DEL (`\x01`-`\x1f`,
   `\x7f`). Also reject those bytes if they appear literally.

Fail-closed handling:

- **Candidate path malformed / unstable / control character:** `evaluate`
  returns `allowed: false` with reason `"malformed url path"`. Do not fall
  through to in-scope allow. This is the same deny-by-default posture already
  used for bad `--url` values in `main` (lines 189-194).
- **Path-rule pattern malformed / unstable / control character:** treat as a
  policy error and deny the whole evaluation, reason
  `"invalid path pattern"`. Skipping the rule would drop an exclusion.

`main` already converts `ValueError` into a denied JSON decision. Raising
`ValueError` from canonicalization is acceptable if `evaluate` lets it
propagate, or `evaluate` can catch it and return `decision(...)`. Prefer
returning a decision from `evaluate` so CLI and direct callers share one path.

### Candidate path canonicalization

Input: `urlparse(url).path or "/"`.

1. Run shared percent-decode. `%2f` / `%2F` become `/`. `%5c` / `%5C` become
   `\`. `%2e` / `%2E` become `.`. `%61` becomes `a`.
2. Replace every `\` with `/`.
3. If the path does not start with `/`, prefix `/`. URL paths from `urlparse`
   already do; keep the guard for helper-level tests.
4. Collapse every run of `/` to a single `/`. This turns `//admin` and
   `///admin` into `/admin`. Root stays `/`.
5. Resolve `.` and `..` with RFC 3986 `remove_dot_segments` semantics:
   - drop `.` segments
   - `..` pops the previous segment and never climbs above root
     (`/../admin` -> `/admin`, `/foo/../..` -> `/`)
   - preserve a trailing slash when the pre-resolve path ended with `/` and
     the result is not empty (`/admin/` stays `/admin/`, `/admin/.` becomes
     `/admin/`, `/admin/..` becomes `/`)
   Implementation may call `posixpath.normpath` **after** collapsing repeated
   slashes, then restore a trailing slash when the collapsed path ended with
   `/` and `normpath` stripped it. Do not feed a still-doubled leading slash
   to `normpath`. Map `normpath` result `.` to `/`.
6. Apply `str.lower()` so path folding matches host folding on line 124.
   Document this as ASCII-oriented case folding consistent with the rest of
   the file.

Worked examples:

| Raw path | Canonical path |
| --- | --- |
| `/ADMIN` | `/admin` |
| `//admin` | `/admin` |
| `/%61dmin` | `/admin` |
| `/%2561dmin` | `/admin` |
| `/foo/../admin` | `/admin` |
| `/./admin` | `/admin` |
| `/\admin` | `/admin` |
| `/%2fadmin` | `/admin` |
| `/%5cadmin` | `/admin` |
| `/foo/%2e%2e/admin` | `/admin` |
| `/admin/` | `/admin/` |
| `/admin` | `/admin` |
| `` (empty) | `/` |
| `/public/item` | `/public/item` |

### Pattern canonicalization

Input: the rule `pattern` string.

1. Run the same percent-decode, treating `%` sequences in the literal parts
   of the pattern. `%2a` decoding to `*` would **create** a glob; fail closed
   on any path pattern whose decoded form newly introduces `*`, `?`, `[`, or
   `]` that were not present in the original pattern. Literal globs already
   in the original pattern stay globs.
2. Replace `\` with `/`.
3. Ensure a leading `/` if the original pattern started with `/` or with a
   decoded slash. Path patterns in this repo are absolute (`/private/*`,
   `/public/*`). If a pattern does not start with `/` after decode, fail
   closed as `"invalid path pattern"` rather than guessing.
4. Collapse repeated `/`.
5. Resolve `.` and `..` in the literal segments. Keep `*`, `?`, and `[...]`
   as whole segments or as characters inside a segment. `posixpath.normpath`
   already leaves `/admin/*`, `/admin/?`, and `/admin/[a]` unchanged; use it
   only after slash collapsing, then restore a trailing slash on the pattern
   when the collapsed pattern ended with `/` and did not end with a glob
   wildcard that already consumed the slash semantics.
6. Apply `str.lower()` to the whole pattern. Character class `[A-Z]` becomes
   `[a-z]`, which is consistent once candidate paths are lowercased.

Do not run `fnmatch` translation on the candidate. Only the pattern is a glob.

### Matching after canonicalization

In `evaluate`, after URL parse:

1. Canonicalize the candidate path. On failure, deny.
2. Pass the canonical path into both out-of-scope and in-scope matching.

In `rule_matches` for `kind == "path"`:

1. Canonicalize `pattern`. On failure, signal policy error to `evaluate`
   (preferred) or treat as non-match only for in-scope rules. Exclusions must
   fail closed.
2. Match with `fnmatch.fnmatchcase(canonical_path, canonical_pattern)`.
3. Trailing-slash policy, chosen to close denies without widening allows:
   - Keep RFC trailing-slash preservation so `/admin/` still matches
     out-of-scope `/admin/*` (`fnmatch('/admin/', '/admin/*')` is currently
     true because `*` matches empty).
   - Keep `/admin` from matching `/admin/*` (current glob contract:
     `/admin/*` means children, and `/admin/` is the child-empty form).
   - **Out-of-scope only:** if the canonical pattern has no glob
     metacharacters, also treat a single trailing slash as equivalent, so
     exclusion `/admin` denies both `/admin` and `/admin/`.
   - **In-scope:** keep exact/glob semantics. In-scope `/admin` continues to
     miss `/admin/`. That avoids expanding allow.

`/admin` vs `/admin/` vs `/admin/*` after the fix, with both exclusions
`/admin` and `/admin/*` present:

| Canonical candidate | Out-of-scope `/admin` | Out-of-scope `/admin/*` | Result if host is in scope |
| --- | --- | --- | --- |
| `/admin` | match | miss | deny |
| `/admin/` | match (deny-side slash equivalence) | match | deny |
| `/admin/x` | miss | match | deny |

If only `/admin` is excluded, `/admin/x` remains governed by in-scope rules,
same as today.

Reuse the path already produced by `normalize_url_host` if convenient, but
`evaluate` can keep parsing `url` as long as it canonicalizes before matching.
Stop comparing the raw `urlparse` path.

## Files to change on the implementation pass

- `tools/scripts/scope-guard.py` — add canonicalizers, fail-closed errors,
  use canonical path/pattern in `rule_matches` / `evaluate`.
- `tools/tests/test_scope_path_normalization.py` — new unittest module.
- `README.md` — one short note that path rules match a canonicalized URL path
  and that malformed path encoding denies. Keep the existing deny-first
  wording.

Leave `tools/scripts/scope-guard.sh` unchanged: it execs the Python CLI.

Do not change dashboard Node tests unless a later pass wants one extra CLI
assertion. Python CLI tests are the contract for this gate.

## TDD test plan

Write the new tests first and confirm they fail on current `master` (RED),
then implement until they pass (GREEN). Existing suites must stay green.

### Where tests live

Follow repo convention: stdlib `unittest` under `tools/tests/`, discovered by:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -v
```

There is no pytest, ruff, or Python linter config in the repo. CI currently
lints Markdown, shell, JSON, YAML, offline links, and skill frontmatter
(`.github/workflows/lint.yml`, `.github/workflows/validate-skills.yml`).
Python tests are documented in `README.md` and `docs/CI.md` and are the
behavioral check.

### How to import `scope-guard.py`

The filename is hyphenated, so it is not a normal package import. Two existing
styles are both valid; use both, matching current tests:

1. **Helper unit tests.** Load the module with `importlib.util.spec_from_file_location`,
   the same pattern as `tools/tests/test_param_classes.py` and
   `tools/tests/test_classify_endpoints.py`:

   ```python
   import importlib.util
   from pathlib import Path

   SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scope-guard.py"

   def load_module():
       spec = importlib.util.spec_from_file_location("scope_guard", SCRIPT)
       assert spec is not None and spec.loader is not None
       module = importlib.util.module_from_spec(spec)
       spec.loader.exec_module(module)
       return module
   ```

   Call `canonicalize_url_path` / `canonicalize_path_pattern` directly for
   table-driven algorithm tests.

2. **CLI / evaluate tests.** Copy `scope-guard.py` into a disposable repo
   layout `tools/scripts/scope-guard.py` plus `programs/example.test/scope.json`,
   because `repo_root()` is `Path(__file__).resolve().parents[2]`. This is the
   pattern in `tools/tests/test_scope_policy_integrity.py` and
   `tools/tests/test_integration_scope_contract.py`. Invoke:

   ```bash
   python3 -B tools/scripts/scope-guard.py example.test --url URL --action scan
   ```

   Assert exit code, `allowed`, `reason`, and that `scope.json` is unchanged.

CLI tests are mandatory for the bypass vectors: they prove the public gate,
not only the helper.

### Fixture policy for bypass tests

Use one policy for deny-bypass cases:

```json
{
  "inScope": [{"type": "host", "pattern": "*.example.test", "actions": ["scan"]}],
  "outOfScope": [
    {"type": "path", "pattern": "/admin", "actions": ["scan"]},
    {"type": "path", "pattern": "/admin/*", "actions": ["scan"]}
  ]
}
```

Every listed bypass URL must return `allowed: false` and
`reason: "matched out-of-scope rule"` after the fix. Legitimate
`https://api.example.test/public` must remain allowed.

Add a second policy for in-scope path rules:

```json
{
  "inScope": [{"type": "path", "pattern": "/public/*", "actions": ["scan"]}],
  "outOfScope": [{"type": "path", "pattern": "/public/secret", "actions": ["scan"]}]
}
```

### Unit tests: canonicalizer

`test_canonicalize_url_path_table` — each raw path maps to the expected
canonical path (case, `//`, `%61`, `%2561`, `.`, `..`, `\`, `%2f`, `%5c`,
encoded dots, trailing slash preserved, empty -> `/` handled by caller).

`test_canonicalize_url_path_rejects_malformed_percent` — `%`, `%2`, `%GG`,
`%2G`.

`test_canonicalize_url_path_rejects_invalid_utf8` — `%c0%af`, `%ff`.

`test_canonicalize_url_path_rejects_nul_and_controls` — `%00`, `%0a`, `%0d`,
literal NUL if injected at helper level.

`test_canonicalize_url_path_rejects_over_decode_limit` — six nested encodings
of `a` (`%2525252561` or equivalent) fail closed.

`test_canonicalize_path_pattern_preserves_globs` — `/Admin/*`, `/admin/?`,
`/admin/[xy]` keep metacharacters and lowercase literals.

`test_canonicalize_path_pattern_rejects_decoded_glob_injection` — a pattern
that decodes `%2a` into `*` fails closed.

`test_canonicalize_path_pattern_resolves_dots_and_slashes` — `/foo/../Admin/*`
-> `/admin/*`.

### CLI tests: every bypass vector

Each of the following URLs must be denied by the fixture policy above:

- `https://api.example.test/admin` (non-regression)
- `https://api.example.test/admin/` (trailing slash; currently denied via
  `/admin/*`, must stay denied, including when only `/admin` is excluded)
- `https://api.example.test/admin/x` (non-regression for `/admin/*`)
- `https://api.example.test/ADMIN` (case)
- `https://api.example.test/Admin` (case)
- `https://api.example.test//admin` (double slash)
- `https://api.example.test///admin` (repeated slash)
- `https://api.example.test/%61dmin` (single encoding)
- `https://api.example.test/%2561dmin` (double encoding)
- `https://api.example.test/%252561dmin` (triple encoding, still within limit)
- `https://api.example.test/foo/../admin` (`..`)
- `https://api.example.test/./admin` (`.`)
- `https://api.example.test/./../admin` (combined dots)
- `https://api.example.test/\admin` (backslash)
- `https://api.example.test/%2fadmin` (encoded slash)
- `https://api.example.test/%2Fadmin` (encoded slash, upper hex)
- `https://api.example.test/%5cadmin` (encoded backslash)
- `https://api.example.test/%5Cadmin` (encoded backslash, upper hex)
- `https://api.example.test/foo/%2e%2e/admin` (encoded `..`)
- `https://api.example.test/foo/%2e/admin` (encoded `.`)

Fail-closed CLI cases, expected `allowed: false` (reason may be
`"malformed url path"`):

- `https://api.example.test/%`
- `https://api.example.test/%2`
- `https://api.example.test/%GG`
- `https://api.example.test/admin%00`
- `https://api.example.test/%00admin`
- `https://api.example.test/admin%0a`
- over-limit encoding of `/admin`

Malformed input must **not** be allowed by the host-wide in-scope rule.

### CLI tests: globs, trailing slash, non-regression

- Existing `/private/*` + `/private/item` deny (`scan`) and allow (`recon`)
  from `test_integration_scope_contract.py` still hold.
- Existing `/public/*` + `/public/item` allow still holds.
- `/public/*` does not allow `/public/../admin` when `/admin` is excluded
  (dot resolution must happen before in-scope match).
- `/public/*` does not allow `/public/%2e%2e/admin`.
- In-scope `/public/*` still misses `/public` (glob contract unchanged).
- Out-of-scope `/admin` denies `/admin/` even if `/admin/*` is absent.
- In-scope `/admin` does **not** start allowing `/admin/` (no allow expansion).
- Host-only `--host api.example.test` still ignores path rules.
- `--url` with `?` still rejected as a wildcard candidate.
- `/admin;jsessionid=x` remains denied (already true via `urlparse` params).
- `/foo;bar/admin` : document current miss; do not require semicolon stripping
  in this change.
- Unrelated path `/public` remains allowed under the bypass fixture.
- Action scoping: out-of-scope `/admin` with `actions: ["scan"]` still allows
  `recon` on `/ADMIN` only if in-scope permits `recon`. Prefer a fixture
  whose in-scope actions include `recon` so the test isolates path matching
  from action fallback.
- Malformed `outOfScope` schema tests in `test_scope_policy_integrity.py`
  remain unchanged and passing.
- Host and URL rule tests in `test_integration_scope_contract.py` remain
  unchanged and passing.

### Suggested test method names

- `test_canonical_admin_still_denied`
- `test_case_bypass_denied`
- `test_double_slash_bypass_denied`
- `test_single_percent_encoding_bypass_denied`
- `test_double_percent_encoding_bypass_denied`
- `test_triple_percent_encoding_bypass_denied`
- `test_over_limit_percent_encoding_denied`
- `test_dot_segment_bypass_denied`
- `test_dotdot_segment_bypass_denied`
- `test_backslash_bypass_denied`
- `test_encoded_slash_bypass_denied`
- `test_encoded_backslash_bypass_denied`
- `test_encoded_dot_segments_bypass_denied`
- `test_trailing_slash_denied_by_exact_admin_exclusion`
- `test_malformed_percent_denied`
- `test_nul_and_control_bytes_denied`
- `test_glob_child_still_denied`
- `test_public_path_still_allowed`
- `test_in_scope_path_glob_does_not_survive_dotdot`
- `test_in_scope_exact_admin_does_not_gain_trailing_slash`
- `test_host_only_check_ignores_path_rules`
- `test_query_url_still_rejected_as_wildcard`

Use `subTest` for table rows, matching existing scope tests.

## Implementation order

1. Add RED tests in `tools/tests/test_scope_path_normalization.py`.
2. Run the new module and confirm the bypass cases fail on current code.
3. Implement canonicalizers and wire them into `evaluate` / `rule_matches`.
4. Re-run the new module (GREEN).
5. Run the full Python suite and the existing scope contract tests.
6. Update the short README note.
7. Run Markdown lint if `markdownlint` is available; otherwise rely on CI.

## Verification commands

From the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -p 'test_scope_path_normalization.py' -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -p 'test_integration_scope_contract.py' -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -p 'test_scope_policy_integrity.py' -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -v
```

Optional, matching documented local checks in `docs/CI.md`:

```bash
python3 tools/validate-skills.py .claude/skills/
```

If Node dashboard dependencies are already installed:

```bash
cd dashboard && npm test
```

Do not install packages solely to run this fix. Dashboard tests do not
currently cover path canonicalization.

Manual spot-check after implementation, using a throwaway `scope.json`:

```bash
python3 tools/scripts/scope-guard.py example.test --url 'https://api.example.test/%2561dmin' --action scan
python3 tools/scripts/scope-guard.py example.test --url 'https://api.example.test/foo/../admin' --action scan
python3 tools/scripts/scope-guard.py example.test --url 'https://api.example.test/public' --action scan
```

The first two must exit `1` with `"matched out-of-scope rule"` or
`"malformed url path"`. The third must still follow the fixture policy.

## Residual risks (explicitly out of this change)

- `type: "url"` rules still compare the raw candidate URL.
- Non-final semicolon matrix parameters remain in the path.
- Path rules still do not bind a host; a path exclusion applies on every host
  that reaches path matching. That is existing policy semantics
  (`docs/AUDIT.md` lists host/path binding as an undecided product question).
- The guard is still a CLI check. Callers must invoke it; this fix does not
  wire it into `recon.sh` / `hunt.sh`.

## Acceptance

The implementation pass is done when:

- every listed bypass URL is denied by out-of-scope path rules
- malformed, over-encoded, NUL, and control-character paths deny closed
- glob metacharacters in patterns still work
- existing host/url/path contract tests pass
- in-scope allows are not widened by trailing-slash or semicolon handling
- only the files named above change, plus this plan if it is kept in tree
