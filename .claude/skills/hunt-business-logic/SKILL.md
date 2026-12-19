---
name: hunt-business-logic
description: "Trigger: examining an authorized business workflow for broken invariants. Compare synthetic account and transaction controls without real financial effects."
---

## Activation Contract

Use for authorized checkout, verification, subscription and entitlement flows.
Produce an evidence-backed comparison of intended and observed server-side controls.
Work in a designated test environment for writes; do not complete real transactions.

## Hard Rules

- Limit assets and techniques to the engagement's explicit authorization.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond your own test accounts.
- No denial-of-service or destructive actions; state changes need explicit permission.
- Use synthetic fixtures, minimum proof and stop on real data or unexpected effects.
- No installation, third-party services, other-host pivoting or creation of accounts.
- Do not ship goods, move money, send messages to others or alter production privileges.

## Map the workflow

Review captured flows and authorized source for `/checkout`, `/order`,
`/subscribe`, `/payment`, `/verify`, `/callback` and `/webhook`.
Map the actors, transitions, preconditions, canonical price, ownership and postconditions.
Look for client-side price arithmetic, hidden verification steps, client-supplied
`verified`, order identifiers or forwarding headers, and internal routes.
A reachable internal page or missing UI control alone is not an impact.

## Synthetic invariant checks

Only with explicit state-change permission and isolated test fixtures, compare
valid baseline and one changed field. Stop before payment, fulfillment or messaging.
Example request shape, only in the designated test environment:

```http
POST /api/order HTTP/1.1
Content-Type: application/json

{"items":[{"id":"test-item","qty":-3,"price":50}]}
```

Compare `qty: 1`, zero, negative and fractional quantities; decimal rounding,
large values and currency substitutions against server-side validation.
Compare a canonical item price against a client-supplied `price`; ensure the
server recomputes totals and rejects invalid quantities rather than flooring totals.
For subscriptions inspect `PUT /v2/seats` with synthetic `price` and quantity;
for checkout compare active price IDs against archived or unassociated IDs.
Never submit a real order or use an actual payment provider.

For test-only verification, compare the same operator-owned account before and
after verification, and an attempted step skip; do not submit another person's
email or telephone. Check that the backend, not just the UI, enforces the gate.
Use only existing test accounts; do not replay another person's tokens.

## Controls and boundaries

Inspect whether callback signature checks bind the exact payload to the sender,
and whether idempotency binds an event or one-time coupon to a single transition.
Do not send forged payment callbacks, redeem credits, or execute concurrent
redemption races on production. In an isolated approved test fixture, compare a
valid baseline with missing or invalid signature and a bounded duplicate event.
Inspect `X-Forwarded-For`, `X-Real-IP` and `CF-Connecting-IP` trust configuration;
do not spray requests or attempt rate-limit exhaustion. A header difference or
HTTP 200 alone does not prove a bypass or a durable business-state change.

## Validation

Check scope with `tools/scripts/scope-guard.py`. Compare baseline, changed input
and server-side test-state outcome using only synthetic evidence. Record relevant
request shapes, redacted responses, expected invariant, observed delta and precise
reproduction steps under the program folder. Explain demonstrated impact and its
limitations; do not claim financial loss from a hypothetical or aborted checkout.
Use `tools/scripts/build-report.py` for a supported report.
