---
name: hunt-html-injection
description: "Trigger: HTML injection, markup injection, unescaped user input reflected as raw HTML in a page, email or notification. Detect injection of markup tags in text-display surfaces; separate HTML injection from script execution and detect only, never extract data."
---

## Activation Contract

Use when user-supplied input is rendered back as raw markup instead of escaped text. Produces a detection with the exact reflected vector and the rendering context; stops at proof that markup is interpreted, and does not extract data, capture credentials or fetch third-party resources.

## Hard Rules

- Test only inputs, pages and accounts covered by the engagement. Confirm the host with `tools/scripts/scope-guard.py` before each request.
- Use a unique canary string per test run and content that is inert with respect to data: no scripts that read cookies, no external references, no auto-loading resources.
- Detect only. Do not exfiltrate page content, session data or tokens through the injected markup, and do not use dangling or unterminated tags to capture data.
- Never embed an external image, script, stylesheet or form action pointing at a host you do not control. Use inert markers or hosts you own and control explicitly.
- Stored injection: inject only into your own test account or a record you created. Do not inject into another user's content.
- Minimum necessary proof: the raw request, the raw response containing the unescaped vector, and the rendering context. Stop there.

## Vulnerability Model

HTML injection means user input reaches an HTML context without escaping, so the browser parses the injected string as markup instead of displaying it. Unlike script injection, no script execution is required: `<b>`, `<h1>`, `<a>`, `<img>`, `<form>` and `<meta>` are enough to prove the class.

Impact classes:

- Markup defacement and layout manipulation on a trusted domain.
- Injected phishing links or forms on a trusted origin, raising the phishing credibility of the URL.
- Redirect through an injected `<meta http-equiv="refresh">` on the trusted origin.
- A stepping stone to script execution when only `<script>` is filtered.

## Attack Surface

Any input that is reflected or stored and later displayed in an HTML context:

- Search boxes (`?q=`), filter and sort parameters.
- Comments, feedback, reviews, support tickets.
- Profile fields: display name, bio, username, avatar alt text.
- Error and status messages (`?error=`, `?message=`).
- Contact-form subject and body, notification templates.
- Fields visible only to administrators: ticket titles, usernames in logs, audit rows.

Notification and email contexts deserve separate attention: a field reflected unescaped into a transactional message renders as markup in the recipient's mail client, an audience the web UI cannot reach. Verify that context by reading the message that arrived in your own test mailbox; do not add tracking or remote references to the message.

## Detection Steps

### Reflected injection

Send a tag carrying a unique canary and inspect the raw response body:

```
<b>CANARY-8F31</b>
"><b>CANARY-8F31</b>
```

The signal is literal `<` and `>` around the canary in the response. A safe application renders `&lt;b&gt;CANARY-8F31&lt;/b&gt;`.

When `<b>` is filtered or escaped, vary the tag rather than escalating:

```
<h1>CANARY-8F31</h1>
<a href="https://example.invalid/phishing" title="CANARY-8F31">link</a>
<img src="https://example.invalid/pixel.png" alt="CANARY-8F31">
```

Use a host you control for any referenced resource, and keep the reference inert. Do not point the reference at an unrelated third-party service.

Attribute-context and attribute-breakout variants matter when the canary lands inside an attribute:

```
" onmouseover="CANARY-8F31
"><b>CANARY-8F31</b>
```

### Stored injection

Inject the canary through the storage endpoint with your own account, then request the page that displays the value and check for the same literal brackets. Note the storage path, the display path and the delay before rendering.

### Context classification

Record where the canary landed: element text, attribute value, URL, JavaScript string, CSS or style. The context determines the follow-up class, and a context that only permits inert markup keeps the severity low.

## Distinguishing HTML Injection from Script Execution

- HTML injection: the tag renders as markup; no script runs.
- Script injection: the injected statement executes.

A filter that blocks `<script>` but allows `<img>` or `<h1>` is a filter, not a defense. When the vector indicates script execution is also possible, hand off to the script-injection validation workflow in this repo and keep the two findings separate.

## False Positives

- The application escapes the input: `&lt;` in the body closes the class.
- The canary appears inside a `text/plain` or JSON response: no browser rendering occurs.
- The vector is reflected only in an error-log or analytics view the attacker cannot reach.
- The canary appears in the response but is not rendered by the browser (for example inside a script block): reclassify as a context-specific issue.

## Validation

Proof for a report:

1. The raw request that carries the canary.
2. The raw response showing the canary with literal angle brackets, not escaped entities.
3. The rendering context and, for stored injection, the storage path plus the display path.
4. A screenshot of the rendered result on your own test account.

Store the evidence under `programs/<target>/vulns/<finding-slug>/` with `tools/scripts/evidence-vault.py`, confirm scope with `tools/scripts/scope-guard.py`, and draft the report with `tools/scripts/build-report.py`. State the class as HTML injection, and state separately whether script execution was demonstrated.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
