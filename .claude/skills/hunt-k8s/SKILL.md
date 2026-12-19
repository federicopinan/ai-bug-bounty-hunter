---
name: hunt-k8s
description: "Trigger: assess an authorized Kubernetes or container exposure. Identify bounded anonymous access and privilege signals without secret reads, execution, or pivoting."
---

## Activation Contract

Use on explicitly in-scope Kubernetes, kubelet, dashboard or container infrastructure.
Produce a scoped, evidence-driven exposure assessment; a responding service is not cluster compromise.
Do not execute commands in workloads or retrieve cluster secrets.

## Hard Rules

- Test only assets and techniques authorized by the program and engagement.
- No exfiltration, data extraction, or third-party callbacks.
- Do not capture credentials outside the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected sensitive data.
- No tool installation, third-party services, or pivoting to other hosts.
- Do not create pods, accounts, containers, images, or persistence; do not read secrets or logs.

## Fingerprint and boundaries

Review already-known in-scope service endpoints, not port ranges or unrelated hosts.
For an authorized API server, compare unauthenticated responses to:

```http
GET /version HTTP/1.1
Host: target.example

GET /api HTTP/1.1
Host: target.example
```

`/healthz` is another potential non-sensitive signal. Record status, product and version only;
redact sensitive content. A version or exposed service is a lead, not proof of a CVE.
The API server commonly uses 6443; kubelet ports 10250 and 10255 have distinct functions.
Read-only 10255 exposure is not proof of command execution on 10250.

## API authorization

A `200` from an anonymous API or namespace list can be RBAC-filtered or empty; it does not mean
cluster-admin. If the program explicitly authorizes the non-persistent review request, compare
anonymous and operator-owned test identity using a dedicated test namespace:

```http
POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews HTTP/1.1
Content-Type: application/json

{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"test-namespace","verb":"get","resource":"pods","name":"test-pod"}}}
```

Inspect `status.allowed`, `denied`, `reason` and `evaluationError`; a review is an authorization
signal, not evidence that a privileged operation was performed. A SelfSubjectRulesReview may give
an incomplete rules list. Use only a controlled test resource and do not fetch secrets, tokens,
other workloads or resource contents. Avoid high-volume access checks.

## Kubelet, etcd and dashboard

Kubelet `/run` is an execution endpoint; `/exec` uses a streaming protocol and a plain redirect
is not command output. Do not invoke either. A dashboard HTML login page is not unauthenticated
API access. An etcd peer response or TLS error is not evidence that its client API permits reads.
Do not query etcd key ranges or inspect values. Treat `nodes/proxy`, `pods/exec`, secret access,
Docker socket access, and container escape as potential impact only unless safely demonstrated.

Review admission-controller and Helm/Tiller exposures from existing authorized configuration or
non-sensitive banners. Version matches, including IngressNightmare and runc advisories, are leads;
confirm product and affected version against the relevant vendor advisory before citing a CVE.
Do not submit malicious admission objects, start containers, or access host files.

## Validation

Check scope and program policy with `tools/scripts/scope-guard.py` before any live request.
Keep redacted response metadata, exact endpoint, review result and negative controls in the program
folder. Do not save service-account tokens or other secret values; stop if one appears.
Report only observed behavior with `build-report.py`; distinguish a review's allowed result from
actual exploitation, and describe untested impact as unconfirmed.
