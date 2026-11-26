---
name: evidence-hygiene
description: "Trigger: preparing screenshots, HTTP evidence, HAR files, or proof-of-concept attachments. Minimize and redact sensitive evidence before reporting."
---

## Boundaries

Follow the engagement's verified scope, permitted methods, data-handling rules and stop conditions. Stop when the user or program requires it, or when a boundary is unclear. Do not exfiltrate data, install tools, or perform additional testing just to produce evidence. Use controlled accounts and synthetic markers where authorized; stop collecting once minimal proof is obtained.

## Capture and sanitize

1. Plan the minimum evidence needed to show the observed behavior. Record the time, controlled test context, finding and reproduction step without unnecessary identifiers.
2. Prefer not to capture sensitive material. Crop to relevant output and hide request, storage and browser panels that are not needed. A hidden panel or authenticated browser request does not guarantee that the response, URL, logs or screenshot is safe.
3. Redact passwords, cookies, tokens, authorization and CSRF values, API keys, personal data and other sensitive values in all artifacts, including test-account credentials and metadata. Replace values with consistent placeholders while retaining only the field names, response shape and context needed for proof. Do not assume a cookie or correlation identifier is harmless.
4. Review screenshots at full resolution, including URL bars, backgrounds and annotations. Apply irreversible redaction to the exported image; cropping or an overlay alone may leave recoverable content. Reference sanitized, numbered artifacts in the evidence log.
5. Avoid attaching a HAR when a sanitized excerpt suffices. If a HAR is necessary and allowed, inspect headers, cookies, query strings, URLs, bodies, embedded or encoded data, and metadata for secrets and personal data. Header-only filters and automated scans are incomplete; manually review the resulting artifact. If it cannot be safely sanitized, do not attach it.
6. Before sharing, independently review every exported file and report excerpt for sensitive values. Share only through the approved channel and according to engagement retention rules; never offer unredacted sensitive evidence. If credentials were exposed, stop and follow the authorized incident and rotation procedure without revealing their values.

## Output

Provide an evidence index with sanitized artifact paths, finding and reproduction-step links, timestamps where useful, and any redaction or verification limitations. Do not claim sanitization is complete solely because an automated search found nothing. Respect confidentiality and retain only what the engagement permits.

See [NOTICE.md](NOTICE.md) for attribution.
