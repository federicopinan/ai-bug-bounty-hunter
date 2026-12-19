---
name: vmware-vcenter-attack
description: "Trigger: review an authorized VMware management-plane inventory. Triage supplied versions and configuration offline without exploitation or network probes."
---

## Activation Contract

Use for in-scope vCenter, ESXi, Workspace ONE or Aria evidence.
Review supplied inventory, configuration and advisory information offline.
Produce candidate exposures and controls without accessing systems or exploiting CVEs.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never plant files, create accounts, spray passwords or access discovered datastores.

## Product inventory

- Distinguish vCenter, ESXi, Workspace ONE and Aria product roles and components.
- Record supplied version, build, enabled services, plugin status and collection date.
- Branding, certificates and UI paths are hints, not conclusive product identification.
- `/ui`, `/sdk` and `/mob` may indicate vCenter; `/SAAS` may indicate Workspace ONE.
- A reachable management plane alone is not evidence of anonymous administrative access.
- Do not request these paths or use credentials; review supplied evidence only.
- Do not follow an internally referenced host or assume it is in scope.

## Advisory comparison

- Compare exact builds and prerequisites against supplied vendor security advisories.
- Review CVE-2021-21972, CVE-2021-21985 and CVE-2021-22005 for vCenter components.
- Review CVE-2022-22954 for Workspace ONE and CVE-2023-20887 for Aria.
- Review CVE-2023-34048 for vCenter DCE/RPC and CVE-2024-37085 for ESXi AD integration.
- CVE-2024-22273 concerns storage-controller access; do not describe it as pre-auth Aria SSRF.
- Consider OpenSLP exposure for applicable ESXi builds and configurations.
- An endpoint status or version match alone does not prove a CVE is exploitable or fixed.
- Account for disabled features, vendor backports and incomplete build evidence.
- Do not send exploit payloads, upload files, execute commands or test default passwords.

## SSO and management controls

- Review supplied SAML configuration for signature, audience and recipient validation.
- Review identity-source access, management network restrictions and privileged roles.
- Assess whether the Managed Object Browser is intended to be exposed and access-controlled.
- Do not enumerate LDAP or browse objects, sessions or datastores.
- Review supplied logs for unexpected management authentication or service crashes.
- A crash or authentication failure alone is not proof of compromise.

## Controls and validation

- Recommend supported vendor patches and restricted management-plane access.
- Minimize plugins, enforce MFA where supported and monitor privileged actions.
- Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
- Preserve minimal redacted version and configuration evidence under the program folder.
- Use `build-report.py` only when evidence supports the stated finding and impact.
- Report missing build details, advisory prerequisites and unverified assumptions.
