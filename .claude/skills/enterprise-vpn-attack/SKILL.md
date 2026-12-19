---
name: enterprise-vpn-attack
description: "Trigger: an authorized remote-access gateway needs review. Triage supplied VPN fingerprints and configuration offline without live probes."
---

## Activation Contract

Use for in-scope enterprise SSL VPN and remote-access appliances.
Review supplied banners, inventory and configuration without contacting the gateway.
Produce candidate exposures and remediation guidance, not a live exploit assessment.

## Hard Rules

- Assess only assets and techniques covered by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never plant files, create accounts, test default passwords, or retrieve appliance secrets.

## Inventory and fingerprint

- Record the supplied appliance name, exact version, build, role and observed timestamp.
- Compare supplied login-page branding, response headers and cookie names.
- `webvpn` can indicate Cisco; `SVPNCOOKIE` can indicate Fortinet.
- `NSC_AAA` can indicate Citrix; `DSAuthSession` can indicate Pulse or Ivanti.
- `BIGipServer` can indicate F5; branding may indicate GlobalProtect or SonicWall.
- These are hints, not conclusive identification; reverse proxies can change responses.
- A missing banner does not prove the system is patched.
- Version strings alone can mislead when fixes are backported.

## Advisory triage

- Compare inventory against supplied vendor advisories and precise affected-build ranges.
- Consider Cisco CVE-2020-3452 and Fortinet CVE-2018-13379 as file-disclosure classes.
- Consider Citrix CVE-2023-4966 as a memory-disclosure class.
- Consider PAN-OS CVE-2024-3400 and Ivanti CVE-2024-21887 as command-injection classes.
- Compare prerequisites such as enabled services, appliance role and configuration.
- Do not perform file reads, memory-disclosure tests, exploit payloads or active scanning.
- A matching version is a candidate exposure, not proof of exploitation.
- A single absent path or response cannot establish that all relevant issues are fixed.

## Authentication and SAML

- Review supplied SAML metadata and configuration for signing and audience restrictions.
- Check actual assertion validation and trust settings, not an isolated metadata flag.
- Review AAA backend mapping and error messages for unnecessary account-state disclosure.
- Generic authentication errors do not reliably identify LDAP or local authentication.
- Do not enumerate users or groups, spray passwords, or attempt default credentials.

## Controls and evidence

- Recommend current vendor-supported patches and restricting management access.
- Recommend MFA, consistent authentication errors and monitored gateway logs.
- Preserve minimal redacted inventory and advisory comparisons with collection dates.
- Record uncertainty about build, enabled features and backported fixes.
- Check scope with `tools/scripts/scope-guard.py` before authorized assessment.
- Store minimal redacted evidence under the program folder.
- Use `build-report.py` when authorized evidence supports the stated finding.
