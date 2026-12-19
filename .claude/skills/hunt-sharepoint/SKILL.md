---
name: hunt-sharepoint
description: "Trigger: assess a permitted SharePoint Server exposure. Identify version, service and authentication signals without exploitation, credential spraying or data extraction."
---

## Activation Contract

Use on explicitly in-scope SharePoint Server farms and their approved endpoints.
Document bounded, non-destructive observations and relevant controls rather than infer exploitation.
Do not assume a version, anonymous page or disclosed token establishes remote code execution.

## Hard Rules

- Test only authorized assets and techniques under program rules.
- No exfiltration, data extraction, or third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Do not spray passwords, enumerate users, access files or deliver exploit payloads.

## Fingerprint

Review already observed response headers: `SPRequestGuid`, `X-MS-InvokeApp`,
`X-SharePointHealthScore`, `MicrosoftSharePointTeamServices`, and `X-Forms_Based_Auth_Required`.
IIS alone does not establish SharePoint. An approved non-sensitive request can be:

```http
GET /_vti_inf.html HTTP/1.1
Host: target.example
```

Compare `FPVersion` with `/_layouts/15/start.aspx` and version headers where available; a major
version does not establish an exact patch level. Use current vendor advisories for edition, build,
support status and vulnerability applicability. A version match is a lead, not proof of a CVE.

## Service and access signals

Potential paths include `/_vti_bin/Authentication.asmx`, `/_api/$metadata`,
`/_layouts/15/Authenticate.aspx`, `/_layouts/15/Picker.aspx`, and
`/_layouts/15/ToolPane.aspx?DisplayMode=Edit`. Only access a specifically authorized endpoint;
do not enumerate users, files, directories or secret-bearing responses. A WSDL advertising `Login`
or `Mode` is a service description, not proof of authentication bypass or absent rate limiting.
`WWW-Authenticate: NTLM` is a negotiation signal, not evidence that authentication succeeded.

A FormDigest, reachable ToolPane page, or empty `__VIEWSTATEENCRYPTED` value is at most a
precondition signal. Do not submit ViewState, obtain machine keys, create shells or POST to ToolPane.
Do not assert ToolShell or RCE based on these signals or an unsupported-version claim alone.

## Controls and false positives

The `/_layouts/15/download.aspx?SourceUrl=` resolver may echo an input in an error without making
an outbound request. An echoed URL is not SSRF; do not use callbacks or test other hosts. A blocked
extension may reflect policy rather than file existence. Picker error differences may reveal type
resolution but do not prove execution or unsafe deserialization; avoid class wordlists.

Authentication redirects and generic error pages may return 200. Compare status, content type and
login-page content against an ordinary authorized baseline. Do not capture `FedAuth`, `rtFa`,
`__REQUESTDIGEST`, or ViewState values in evidence.

## Validation

Verify the asset and technique with `tools/scripts/scope-guard.py` and the program policy first.
Keep redacted endpoint, headers, build evidence and controls under the program folder. Stop on
unexpected sensitive content. Report observed exposure with `build-report.py` and separate any
unverified impact or advisory applicability from demonstrated behavior.
