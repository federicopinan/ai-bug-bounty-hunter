---
name: ios-redteam-pipeline
description: "Trigger: an authorized iOS application artifact needs review. Inspect supplied IPA evidence offline without downloads or live probes."
---

## Activation Contract

Use for an in-scope iOS app with artifacts supplied for the engagement.
Review supplied configuration and analysis offline and identify candidate weaknesses.
Do not acquire packages, inspect device backups, or access a live service.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Do not plant files, create accounts, or replay discovered credentials.

## Artifact inventory

- Record supplied bundle ID, version, distribution channel, artifact provenance and hash.
- Distinguish App Store, TestFlight and enterprise or ad-hoc builds when known.
- A binary unavailable for analysis or encrypted at rest limits coverage.
- Swift binaries may expose fewer Objective-C symbols than expected.
- Cross-platform endpoint differences are leads, not permission to contact hosts.

## Static configuration

- Review supplied `Info.plist` and entitlement evidence for intended app behavior.
- Inspect `NSAppTransportSecurity` and per-domain exceptions in context.
- Note `NSAllowsArbitraryLoads` and `NSAllowsArbitraryLoadsInWebContent` separately.
- Review `NSExceptionAllowsInsecureHTTPLoads` and whether sensitive traffic is affected.
- An ATS exception alone does not prove that sensitive data travels over cleartext.
- Review pinning configuration as a control; its presence is not a vulnerability.
- Inspect `CFBundleURLTypes` and associated domains for intended deep-link handling.
- Trace supplied code paths handling URL, redirect and callback parameters into WebViews.
- Review supplied associated-domain configuration; do not fetch association files.
- Custom scheme collision risk depends on platform behavior and actual app handling.
- Review `keychain-access-groups` for unnecessarily broad sharing without reading items.
- Examine supplied Firebase configuration and embedded secret indicators without recording values.
- Public project identifiers and client API keys do not alone establish unauthorized access.

## Controls and evidence

- Recommend narrowly scoped ATS exceptions and secure transport for sensitive requests.
- Validate deep links and restrict WebView navigation to intended destinations.
- Minimize Keychain sharing and apply appropriate entitlements and access controls.
- Remove embedded credentials and ask the authorized owner to rotate exposed secrets.
- Do not bypass pinning, dump Keychain items or probe discovered backends.
- Preserve only redacted artifact version, configuration location and observations.
- Treat static signals as hypotheses until authorized evidence establishes impact.
- Record incomplete binaries, missing configuration and false-positive explanations.

## Validation

Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
Keep minimal redacted evidence under the program folder and stop on sensitive data.
Use `build-report.py` only when evidence supports the stated finding.
