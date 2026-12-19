---
name: hunt-dom
description: "Trigger: investigating client-side DOM sources, sinks and message origins on an authorized application. Use synthetic markers without callbacks or persistence."
---

## Activation Contract

Use for in-scope DOM clobbering, postMessage and client-side template concerns.
Trace synthetic inputs to observable browser behavior and record controls.
Do not extract data, install persistent workers or contact external services.

## Hard Rules

- Restrict hosts and techniques to explicit engagement authorization.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic markers, minimum proof and stop on real data or unexpected effects.
- No installations, third-party services, pivoting, implants or account creation.
- Never register a service worker or plant persistent content on the target.

## Trace sources to sinks

Review authorized local client code for `location`, `innerHTML`, `eval`,
`script.src`, `dangerouslySetInnerHTML`, `v-html` and `[innerHTML]`.
Identify whether user-controlled markup, URL fragments or messages reach the sink,
and whether sanitization and CSP apply. A dangerous-looking sink alone is a lead.
Use an isolated approved test page and a non-sensitive marker; do not inject
persistent content without explicit authorization.

DOM named elements can shadow application globals. A local synthetic fixture:

```html
<a id="config"></a><a id="config" name="url" href="#synthetic-marker"></a>
```

Compare baseline and resulting `window.config` value, then determine whether
application code actually uses it at a relevant sink. A clobberable global that
never reaches a sink is not an impact. Built-in methods are not automatically
shadowed. Compare rendered DOM with raw markup to identify client-side behavior.

## postMessage

Review both receiver `event.origin` validation and sender `targetOrigin`.
Exact scheme, host and port allowlists are stronger than substring, prefix or
bare suffix checks. Check `event.source` and message schema where relevant.
In an operator-controlled local fixture, send only a harmless synthetic message:

```javascript
frame.contentWindow.postMessage({type: 'test', value: 'SYNTHETIC-MARKER'}, expectedOrigin);
```

Compare trusted and untrusted origin handling without registering domains or
capturing messages containing secrets. A message log alone does not establish
a privileged action. Inspect first-message trust and initialization order; do
not flood a handler to race it.

## Framework, CSS and workers

A local `{{7*7}}` marker rendered as `49` can indicate client-side template
evaluation; compare raw HTML and rendered DOM to exclude server-side rendering.
Do not attempt sandbox escape or command execution. Review sanitizer and library
versions including jQuery CVE-2020-11022/11023, but a version alone is not proof.

A harmless `color:red` fixture can demonstrate CSS injection; inspect CSP
`style-src`, `img-src`, `connect-src` and `default-src`. Do not use CSS
selectors to extract values or cause network callbacks.

Review existing service-worker registration and scope as configuration only.
A worker script must be same-origin; `Service-Worker-Allowed` can widen scope
but cannot make a cross-origin script valid. Do not install a worker or intercept
requests. Persistence and credential theft must not be tested.

## Validation

Run `tools/scripts/scope-guard.py` before testing. Preserve sanitized source,
sink, origin controls, marker-only browser result and observed CSP under the
program folder. Distinguish a candidate from a demonstrated browser effect; do not
claim token theft or state changes. Use `tools/scripts/build-report.py`.
