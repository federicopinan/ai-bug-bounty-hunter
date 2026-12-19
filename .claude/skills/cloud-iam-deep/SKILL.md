---
name: cloud-iam-deep
description: "Trigger: review authorized cloud IAM configuration or supplied evidence. Analyze privilege boundaries offline without credential use or live enumeration."
---

## Activation Contract

Use for an in-scope AWS, Azure, GCP or Kubernetes identity configuration review.
Analyze authorized, supplied policy and audit evidence offline.
Produce bounded hypotheses and controls, not a live permission test.

## Hard Rules

- Assess only assets and techniques authorized by the engagement or program.
- Do not exfiltrate or extract data, or use third-party callbacks.
- Do not capture credentials beyond the operator's own test accounts.
- Do not perform denial-of-service, destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected access or sensitive data.
- Do not install tools, use third-party services, or pivot to other hosts.
- Never retrieve metadata credentials, replay discovered credentials, or create identities or resources.

## Evidence inventory

- Review only supplied, authorized configuration, policy and audit excerpts.
- Record account, tenant, project, resource, principal and collection time in redacted form.
- Record suspected credential type and location, not the credential value.
- An access-key prefix, service-account JSON structure or JWT shape is not proof of validity.
- Separate identities, policies, trust relationships and resource-level controls.
- Note missing policy layers and potentially stale or incomplete exports.

## AWS and Cognito

- Review effective policy statements, explicit denies, boundaries and organizational controls.
- Flag broad actions or resources and unexpected cross-account principals in trust policies.
- For third-party role trusts, review confused-deputy protections such as `sts:ExternalId` in context.
- An absent external ID alone does not establish that an arbitrary principal can assume a role.
- Examine combinations involving `iam:PassRole`, role trust or policy modification as risks.
- Do not assume roles, change policies or attempt privilege escalation.
- Distinguish Cognito User Pools from Identity Pools in supplied app configuration.
- A public Identity Pool ID alone is not a vulnerability or evidence of granted access.
- Compare unauthenticated-role policy and trust restrictions to the intended guest use.
- Do not request guest credentials or probe the role's permissions.

## Azure, GCP and Kubernetes

- Review Azure role assignments and custom roles at their actual scope and inheritance.
- Flag excessive role-assignment, virtual-machine command or managed-identity permissions.
- Review GCP service-account bindings, impersonation permissions and custom role changes.
- Consider inherited organization and project bindings before describing effective access.
- Review Kubernetes role bindings, anonymous access and service-account permissions.
- Flag broad `pods/exec`, secret access, binding, escalation or impersonation privileges.
- Treat metadata-service exposure as a control concern; do not retrieve any tokens.
- Compare all candidate privileges to explicit denies, scope and legitimate operational needs.

## Controls and validation

- Recommend least privilege, restricted trust, short-lived identities and audit monitoring.
- Recommend owner-led credential rotation when an actual exposure is established.
- Prefer policy constraints and resource-scoped grants over broad wildcard permissions.
- Check scope with `tools/scripts/scope-guard.py` before any authorized assessment.
- Preserve minimal redacted policy excerpts and context under the program folder.
- Distinguish configuration risk from demonstrated impact; do not infer effective access from one policy.
- Use `build-report.py` only for a finding supported by reproducible authorized evidence.
