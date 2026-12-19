---
name: hunt-cicd
description: "Trigger: reviewing authorized CI/CD configuration for trust-boundary defects. Use static and synthetic evidence without extracting secrets or running untrusted jobs."
---

## Activation Contract

Use for permitted CI workflows, runner configuration and pipeline trust policies.
Produce an evidence-backed account of reachable untrusted input and privileged sinks.
Prefer offline review of authorized sanitized configuration over executing pipelines.

## Hard Rules

- Only assets and techniques covered by the engagement or program are in scope.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or state changes without permission.
- Use synthetic markers, minimum proof and stop if real secrets or data appear.
- No installation, third-party service use, pivoting or account creation.
- Do not register runners, submit pull requests, plant files or execute target jobs.

## Workflow trust boundaries

Inspect authorized workflow YAML for `pull_request_target`, `workflow_run`,
`actions/checkout`, untrusted `head.sha`/ref and shell `run:` steps.
This illustrative pattern directly interpolates an untrusted title into shell text:

```yaml
on: pull_request_target
jobs:
  check:
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
```

Map source, event privilege, sink, quoting, token permissions, approvals and
branch protection. A privileged trigger alone does not prove injection.
Expressions substituted into shell source differ from values passed via `env:`
and quoted as data. A privileged workflow that checks out untrusted PR code
and executes its scripts is a distinct dangerous-checkout candidate.
Assess self-hosted runner persistence and whether untrusted jobs share its host.
Do not execute a payload or access runner environment variables.

## Cache, identity and CI configuration

Review `actions/cache` keys and `restore-keys`: can an untrusted job populate
a prefix later restored by a privileged build? Track exact trust boundaries;
do not poison caches. Review OIDC issuer, audience and `sub` constraints:
`repo:ORG/*:*` may be overbroad depending on repository and environment policy.
A loose policy is a candidate, not proof that an external actor can assume a role.
Review GitLab `rules:`, protected branches, variable protection and job token
permissions without registering runners or reading variable values.

## Jenkins and artifacts

Review authorized headers such as `X-Jenkins`, route access controls and
verified version information. A login page or 403 on `/script` does not prove
an accessible script console; never execute Groovy to test it.
CVE-2024-23897 is a Jenkins CLI file-read issue; review patch status and
backports without reading server files or downloading a CLI.
Treat artifact, log, image-layer and Terraform state exposure as candidates:
do not retrieve, parse or validate secret values. A 200 response or state
containing only IDs is not proof of credential exposure.
Offline tooling such as actionlint or zizmor is optional if already available;
this repository never installs, downloads or invokes it on the operator's behalf.

## Validation

Use `tools/scripts/scope-guard.py` and preserve sanitized workflow snippets,
source-to-sink path, permissions and baseline controls under the program folder.
Only claim an observed result; static reachability is a candidate, not proof of
execution or role assumption. Stop and notify the owner if secrets appear; do not
copy or use them. Use `tools/scripts/build-report.py` for supported reports.
