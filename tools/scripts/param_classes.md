# Offline per-parameter attack classification

Rank likely attack classes for a parameter name, offline and deterministically:

```sh
python3 tools/scripts/param_classes.py <param-name> [<param-name> ...]
```

Output is JSON Lines: one JSON object per input name, with `param` (the name as
given), `classes` (ranked class list, at most 3) and `noise` (true when the
name is inert tracking/cache noise). `--names` prints the noise-name set as a
JSON array and ignores the other arguments. With no arguments the script prints
usage to stderr and exits nonzero. Nothing is read, written, probed or
executed: the classification depends on the parameter name alone, and the
`url` argument of the underlying function is intentionally unused.

## Class vocabulary

`open-redirect`, `ssrf`, `lfi`, `idor`, `sqli`, `xss`, `auth-bypass`, `mfa`,
`brute-force`, `captcha-bypass`, `forgot-password`, `ato`, `jwt-crypto`,
`websocket`.

## Mapping table

Rules are evaluated in this order and classes are appended in that order; the
result is truncated to the first 3 classes.

    name is one of url uri next dest destination u link target return continue
        -> open-redirect, ssrf
    name contains redirect returnurl return_to callback goto forward
        -> open-redirect, ssrf
    name contains image fetch webhook proxy feed remote load_url
        -> ssrf
    name contains file path template include document folder dir
        and name does not end with "id"
        -> lfi
    name is one of id uid pid oid gid, or ends with "_id" or "id",
        or contains user account order invoice node post item doc page cat tag profile
        -> idor, sqli
    name is one of q s query search keyword filter term sort name email cat tag lang
        -> sqli, xss
    name contains auth token session login sso saml oauth
        -> auth-bypass
    name contains otp mfa 2fa totp captcha recaptcha
        -> mfa, brute-force, captcha-bypass
    name contains reset recover forgot
        -> forgot-password, ato
    name contains jwt
        -> jwt-crypto, auth-bypass
    name contains websocket socket
        -> websocket
    nothing matched
        -> sqli, xss, idor

## Example

```sh
$ python3 tools/scripts/param_classes.py redirect next
{"param": "redirect", "classes": ["open-redirect", "ssrf", "lfi"], "noise": false}
{"param": "next", "classes": ["open-redirect", "ssrf"], "noise": false}
```

## Warning

This is an offline heuristic for planning only. It does not probe anything, does
not confirm a vulnerability, and does not authorize testing. Combine it with the
program's scope policy (`tools/scripts/scope-guard.py`) before any testing.

The rules are adapted from Claude-BugHunter. See `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE`
at the project root for attribution and license terms.
