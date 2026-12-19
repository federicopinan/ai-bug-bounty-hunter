---
name: hunt-ssti
description: "Trigger: suspected server-side template injection or unexpected template evaluation. Detect and document scoped, non-destructive template evaluation."
---

## Activation Contract

Use when an authorized application renders user-controlled text in a server-side template.
Produce a reproducible, minimal evaluation finding with controls and sanitized evidence.
Do not assume arithmetic evaluation proves operating-system command execution.

## Hard Rules

- Test only assets and techniques authorized by the program.
- Do not extract data, transmit it elsewhere, or use external callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive actions, or state changes without explicit permission.
- Use synthetic markers and minimum necessary proof; stop at program limits, unexpected sensitive data, or a stop request.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never plant files, create accounts, or persist a payload as part of this test.

## Attack Surface

Inspect authorized render and preview features, including:

- CMS and documentation template previews.
- Email template previews available to the operator's test account.
- Invoice names, PDF and report renderers.
- Name, bio, description, and subject fields when a non-persistent preview exists.
- Search results, URL paths, and headers reflected in server-rendered pages.

Record whether rendering is server-side, the input context, and the observed output.
A client-side expression evaluation is a different finding.

## Detection and Fingerprinting

1. Capture a normal request and its response as the baseline.
2. Submit one harmless arithmetic expression at a time in the same field.
3. Compare a distinctive calculated result against literal reflection and static page examples.
4. Repeat with a different arithmetic expression as a control.
5. Record which delimiters evaluate; do not assign an engine solely from one result.

| Probe | Possible interpretation if evaluated |
| --- | --- |
| `{{7*7}}` | `49` is consistent with Jinja2 or Twig. |
| `${7*7}` | `49` is consistent with Freemarker, Velocity, or Mako. |
| `#{7*7}` | Together with `${7*7}`, may indicate Freemarker. |
| `<%= 7*7 %>` | `49` is consistent with ERB. |
| `*{7*7}` | `49` is consistent with Thymeleaf. |
| `{{7*'7'}}` | Repeated sevens versus `49` can distinguish Jinja2 from Twig. |

Engine behavior depends on version and configuration; treat these as leads, not identification proof.
A literal expression in an HTML attribute may not be a server-side rendering sink.

## Request Handling

- Preserve the original HTTP method, content type, and field names.
- Use form encoding for a form that expects `application/x-www-form-urlencoded`.
- Use JSON only when the endpoint actually accepts JSON.
- For an editor, retain its record identifier in the original query string if required.
- Obtain any required anti-CSRF token from the operator's own session.
- Prefer the non-persistent `preview` action; do not switch to `save`.
- If the result appears only in an external recipient's message, do not send one to test it.
- Do not enumerate classes, invoke commands, read files, or attempt sandbox escapes.

## False Positives and Impact

- Input appearing unchanged is reflection, not proof of template evaluation.
- A generic error or a status change alone does not establish an injection.
- Exclude a hardcoded example producing the same number as the probe.
- A sandboxed arithmetic result does not establish a sandbox escape or code execution.
- Report the observed boundary and potential impact separately from verified impact.

## Validation

Check the asset against `tools/scripts/scope-guard.py` before testing.
Capture the sanitized baseline, probe, control, response, timestamp and affected field under the program folder.
Confirm independently with a second arithmetic result; mark unobservable results inconclusive.
Use `tools/scripts/build-report.py` to produce the report, including scope, evidence, limitations and remediation.
Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
