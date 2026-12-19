---
name: hunt-race-condition
description: "Trigger: investigate a suspected concurrency or TOCTOU flaw in an authorized application. Compare bounded synthetic actions and persisted state without load testing."
---

## Activation Contract

Use for explicitly approved concurrency testing of a one-time or limited-use state transition.
Prefer a dedicated isolated sandbox and operator-owned test resources; document the actual state.
Do not use this skill as permission to send parallel requests or alter production data.

## Hard Rules

- Test only authorized assets and techniques within engagement scope.
- No exfiltration, data extraction, or third-party callbacks.
- Capture credentials only for the operator's own test accounts.
- No denial-of-service, destructive action, or state change without explicit permission.
- Use synthetic markers and minimum necessary proof; stop on unexpected effects or sensitive data.
- No installation, third-party services, or pivoting to other hosts.
- Obtain explicit approval for concurrency, action, environment, rate and request count first.
- Never brute-force OTPs, exhaust resources, move real money or create test accounts or files.

## Identify candidate transitions

Look for one-use coupons, votes, quota counters, activation, invitations and verification flows.
A UI-disabled button or rate-limit header alone does not establish atomic server enforcement.
Map initial state, check, action and final state. Check-then-act gaps, stale caches, asynchronous
jobs and non-atomic database writes are hypotheses, not observed vulnerabilities.

## Establish a control

Use a dedicated synthetic resource whose authorized operation has a reversible, non-financial effect.
First observe the initial state, one successful operation and the expected sequential duplicate
rejection. Record the same request shape for each attempt, for example:

```http
POST /test-action HTTP/1.1
Host: target.example
Content-Type: application/json

{"resource_id":"operator-owned-test-resource","marker":"race-test"}
```

Only execute if the program explicitly permits this state change. Keep account credentials out of
recorded requests. An idempotency key, unique database constraint or transaction may prevent the
second effect even when both responses appear successful.

## Bounded comparison

Only with explicit concurrency authorization, compare at most two concurrent identical requests
against the sequential control on a fresh synthetic resource. Stay within the agreed lower rate
and count; do not repeat without approval. Capture response codes, request IDs and timestamps.
A second form of race involves two different operations on the same test resource; only compare
those if each action and its combination are explicitly authorized.

HTTP/2 multiplexing can reduce network jitter but does not guarantee simultaneous server execution.
Optional concurrency tools may already exist on the operator's system; this repository neither
installs nor invokes them. Do not use traffic-amplification, smuggling or queue-overload techniques.

## Interpret the result

Two 2xx responses are not proof of duplicate effects: inspect the authorized test resource's final
state through its normal read-only view. A single committed effect, deduplication or an error after
a duplicate response may be correct behavior. Conversely, two committed synthetic effects where
only one was permitted support a bounded integrity finding. Distinguish response timing from actual
server ordering and document uncertainty about internal locking or transaction boundaries.

## Validation

Check target and technique scope with `tools/scripts/scope-guard.py` and program rules first.
Save redacted baselines, request count, timing, responses, final synthetic state and approval context
under the program folder. Stop immediately if the target behaves unexpectedly; do not clean up or
reverse state without explicit authorization. Use `build-report.py` and report measured effects,
not assumed financial damage. PortSwigger's Smashing the State Machine describes race mechanics.
