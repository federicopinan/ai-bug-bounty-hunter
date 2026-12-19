---
name: hunt-graphql
description: "Trigger: assessing an authorized GraphQL endpoint for object and field authorization or API inconsistency. Use bounded synthetic queries and own test identities."
---

## Activation Contract

Use for in-scope GraphQL APIs and their documented REST counterparts.
Produce controlled evidence of resolver and object authorization.
Do not extract other users' data or run expensive and destructive queries.

## Hard Rules

- Only test explicitly authorized assets and techniques.
- No exfiltration, data extraction, third-party callbacks or external services.
- Never capture credentials beyond the operator's own test accounts.
- No denial-of-service, destructive actions or unauthorized state changes.
- Use synthetic fixtures and minimum proof; stop when real data appears.
- Do not install tools, pivot, create accounts or invoke third-party services.
- Do not brute-force OTPs, batch-amplify requests or use recursive depth probes.

## Identify the surface

Review authorized captures and local client code for `/graphql`, `/api/graphql`,
`/v1/graphql`, Apollo, Relay, `operationName`, `query` and `mutation`.
A minimal read-only protocol probe is:

```http
POST /graphql HTTP/1.1
Content-Type: application/json

{"query":"{ __typename }"}
```

When permitted, compare a small `{ __schema { queryType { name } } }` query
with an invalid-field query `{ unknownField }`. A suggestion can reveal a
field name despite disabled introspection. Neither introspection nor a suggestion
alone establishes an authorization finding; `__typename` is not full schema access.

## Object and field controls

With two existing operator-owned test identities and synthetic objects, compare
authorized object access with a single unauthorized cross-context request:

```json
{"query":"query($id: ID!) { node(id: $id) { __typename } }","variables":{"id":"SYNTHETIC_ID"}}
```

Use a designated synthetic field to observe object access, not a real profile,
billing document or private message. A global ID may encode type and identifier;
the resolver still must enforce object ownership and field-level authorization.
Check errors and returned `data`, not HTTP status alone. Stop on real data.

Review subscription channel authorization using only existing owned test channels
and synthetic events, with explicit permission for any event-producing action.
Never subscribe to another person's channel.

## Mutations, costs and API overlap

Compare REST and GraphQL access rules for the same synthetic resource and identity.
Where explicitly authorized, use isolated test fixtures to compare an allowed
mutation with an unauthorized one and inspect the test state; no privilege grants,
real payments, account creation or production changes. Review whether revocation
and cascading effects are consistent between REST and GraphQL; do not run races.
Inspect input-object mass assignment and server-side ownership checks.

Review alias, batch, query-depth and cost limits from configuration or small
bounded harmless queries. Negative pagination values should be rejected;
do not bypass rate limits, amplify load or run deep queries. An alias does not
establish concurrent mutation execution; resolver scheduling varies.
Inspect persisted-query enforcement and URL arguments without triggering
server-side requests to other hosts.

## Validation

Check scope using `tools/scripts/scope-guard.py`. Record the synthetic object,
identity, query, redacted response, expected denial and baseline control under
the program folder. A visible schema, HTTP 200, or GraphQL error alone is not proof
of unauthorized data access. State exact observed impact and limitations; use
`tools/scripts/build-report.py` for a supported report.
