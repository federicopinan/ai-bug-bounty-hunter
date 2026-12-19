---
name: apk-redteam-pipeline
description: "Trigger: an authorized Android application artifact needs review. Inspect supplied APK evidence offline without downloading or probing services."
---

## Activation Contract

Use this skill for an in-scope Android app and an artifact supplied for the engagement.
Produce an evidence-backed review of its configuration and potential attack surface.
Review existing material offline; do not acquire packages or run live probes.

## Hard Rules

- Only assess assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Do not plant files, create accounts, or replay discovered credentials.

## Artifact inventory

- Record the package name, version, provenance, and artifact hash when supplied.
- Distinguish APKs from XAPK bundles and account for base and configuration splits.
- Treat incomplete archives or incomplete analysis as coverage limitations.
- Review only material already provided and authorized for this assessment.
- A referenced hostname or package name is not proof of ownership or scope.

## Static signals

- Review the provided manifest for activities, services, receivers and providers.
- Note `android:exported` and intent filters, accounting for platform-version defaults.
- Check whether permissions restrict access to exported components.
- Trace untrusted intent or URI input to WebView loading, file access or redirection.
- Flag cleartext HTTP configuration and permissive network-security settings for review.
- Examine provided certificate metadata and pinning configuration without connecting to hosts.
- Compare certificate subject, issuer, validity and SAN with the app's documented purpose.
- Review provided Firebase configuration for project and storage references.
- Configuration identifiers and client API keys alone do not prove unauthorized access.
- Record potential hardcoded secret locations and types, never their values.
- An expired token or internal endpoint reference alone does not establish current access.
- Treat generic password matches, test fixtures and public identifiers as possible false positives.

## Controls and evidence

- Recommend minimizing exported components and protecting necessary ones with permissions.
- Validate and constrain deep links, WebView destinations and input handling.
- Remove embedded credentials and rotate exposed secrets through the authorized owner.
- Enforce transport security and maintain certificate pinning appropriately.
- Restrict Firebase and other backend resources with server-side authorization rules.
- Preserve artifact version, relevant configuration location and redacted observations.
- Do not probe a discovered backend or attempt access with embedded credentials.
- Static indicators are hypotheses unless independently supported by authorized evidence.

## Validation

Check the asset and technique against the program scope with `tools/scripts/scope-guard.py`.
Keep minimal, redacted evidence under the program folder and stop if sensitive data appears.
Use `build-report.py` for a report only when evidence supports the stated finding.
Record uncertainty, false-positive explanations and any unreviewed splits.
