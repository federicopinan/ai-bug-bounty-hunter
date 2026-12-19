---
name: supply-chain-attack-recon
description: "Trigger: review authorized software supply-chain artifacts. Analyze provided dependencies and CI configuration offline without publishing or probing."
---

## Activation Contract

Use for supplied in-scope build, dependency, image or SBOM evidence.
Identify candidate supply-chain weaknesses using offline configuration review.
Do not publish packages, submit changes or contact registries and services.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never publish packages, create pull requests, run untrusted build code or touch runners.

## Dependency and artifact inventory

- Review supplied lockfiles, SBOMs and build manifests for direct and transitive dependencies.
- Record artifact version, provenance, package ecosystem and relevant dependency path.
- Compare supplied versions with locally supplied vendor advisories and affected ranges.
- Check whether the vulnerable component is reachable and configured as the advisory requires.
- A package name or version match alone does not prove a vulnerability is exploitable.
- Review internal package references and registry scope mapping in supplied configuration.
- Dependency confusion requires evidence of actual resolution behavior, not just an unclaimed name.
- Do not query registries, register names or publish a test package.
- Treat image metadata and provided layer-analysis results as evidence; do not pull images.
- Record suspected secret locations and types only, never secret values.

## CI workflow review

- Trace untrusted pull-request, issue and branch metadata into shell `run:` steps.
- Flag direct interpolation of untrusted context where shell interpretation can occur.
- Review `pull_request_target` alongside checkout ref, token permissions and secret exposure.
- That event name alone does not establish arbitrary code execution.
- Review self-hosted runner isolation and whether untrusted workflows can reach it.
- Identify mutable third-party action tags and remote scripts executed without integrity checks.
- Pin trusted actions to reviewed immutable commits and minimize workflow token permissions.
- Avoid privileged execution of untrusted pull-request code and isolate build runners.

## Additional controls

- Enforce private package namespace routing and verify dependency provenance.
- Apply lockfiles, integrity checks and controlled dependency updates.
- Monitor maintainer changes and review changes to release and signing pipelines.
- Inspect supplied frontend inventories for historically compromised CDN dependencies.
- A CDN reference alone does not establish compromise; check version and incident context.
- Recommend owner-led secret rotation if an actual exposure is established.
- Do not treat code signing alone as proof of build-system integrity.

## Validation

Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
Keep minimal redacted workflow locations and observations under the program folder.
Use `build-report.py` only when authorized evidence supports the mechanism and impact.
Report configuration risks as candidates where actual resolution or execution is unknown.
