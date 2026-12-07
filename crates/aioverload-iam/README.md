# aioverload-iam

Identity and access for the AiOverload platform: who may do what, on which
resource, with whom — enforced by Cedar policies generated from route
contracts, deny by default, everything audited.

This is the core library every service embeds; the deployable API lives in
the sibling crate [`aioverload-iam-server`](../aioverload-iam-server), and
the admin CLI in [`aioverload-iam-cli`](../aioverload-iam-cli).

## The identity surface

- [`principal`](src/principal.rs) — the three identity kinds — human,
  machine, agent — and the on-behalf-of delegation chain, where an agent's
  authority is always a strictly smaller subset of its delegator's.
- [`token`](src/token.rs) — short-lived PASETO v4 public tokens (Ed25519)
  carrying the subject, kind, scopes and the delegation chain; consumers
  verify with the public-key-only `TokenVerifier`, so the issuer's signing
  secret never leaves the server and issuer and consumer verify
  identically by construction.
- [`apikey`](src/apikey.rs) — machine API keys: generation,
  argon2id-hashed storage, constant-time verification.
- [`policy`](src/policy.rs) — the Cedar policy store: schema and policies
  as data, hot-reloadable, deny by default, a failed reload keeping the
  last good snapshot.
- [`policy_gen`](src/policy_gen.rs) — the generator turning every
  service's route contracts into the Cedar schema and the baseline
  policies — the committed, drift-gated artifacts, one vocabulary for
  routes and tools alike.
- [`authorizer`](src/authorizer.rs) — the single decision function
  `authorize(principal, action, resource, context)` plus the axum
  extractor handing handlers the guard-verified principal: no service
  ever checks permissions its own way.
- [`guard`](src/guard.rs) — the HTTP guard middleware: each route declares
  its action/resource contract (the `x-aioverload-contract` OpenAPI
  extension); a route without one is denied before any handler logic
  runs; every decision is audited, and an allow that cannot be audited is
  withdrawn.
- [`resource`](src/resource.rs) — ownership as a resource attribute:
  policies express "the owner or an admin" through
  `resource.owner.contains(principal.id)`, and the owning service resolves
  the owners through its own `AttributeResolver` at decision time —
  never from client input; a missing or failing resolver can only deny.
- [`nats_creds`](src/nats_creds.rs) — scoped NATS credentials: the legacy
  self-signed account JWT, and the operator-mode user JWT signed by an
  account signing key; both derive their subject permissions from the
  principal's scopes.
- [`operator`](src/operator.rs) — operator-mode custody: the account-JWT
  build/rebuild, the least-privilege SYS push with bounded retry, and the
  bootstrap material.
- [`audit`](src/audit.rs) — audit events (allow, deny, delegated,
  revoked) published on `iam.v0.audit.*` through the
  [`aioverload_events`](../aioverload-events) bus.

## Embedding the guard

The server crate wires the pieces; a service embedding the guard does the
same three steps (the crate-level docs carry the full example):

1. the hot-reloaded policy store, from the generated contracts;
2. the audit sink — the bus publisher, the host adds its durable one;
3. the guard over every route, its contracts parsed from the service's
   committed OpenAPI document.

Delegated agents act on behalf of their delegator: a chain-valid agent
token verifies through the delegation record and evaluates with the
delegator as the decision principal, roles stripped (roles are never
delegated — no chain escalates to org-admin).

## Committed contracts

The iam-server crate's committed contracts live in this crate's
[`contracts/`](contracts) — moved here when the former iam workspace
flattened into the monorepo (ADR-0024 Round B):

- [`contracts/openapi.json`](contracts/openapi.json) — the server's
  OpenAPI document, the committed baseline gated by iam-server's drift
  test (`UPDATE_CONTRACTS=1 cargo test` in that crate regenerates;
  `aioverload-iam-server --write-contracts` writes them from the
  command line);
- [`contracts/cedar/schema.json`](contracts/cedar/schema.json) and
  [`contracts/cedar/baseline.cedar`](contracts/cedar/baseline.cedar) —
  the generated Cedar schema and baseline policies.

The sandbox and workflows crates run fixture tests against
`contracts/openapi.json` (the committed non-Cargo edge in
`tools/xtask/non-cargo-edges.txt` keeps an iam change affecting them in
CI).

## Telemetry and errors

Instrumented with the `tracing` re-exported by `aioverload-shared`; the
library never installs a subscriber — the host binaries call
`aioverload_shared::init` at startup. Errors follow the shared
convention: `SharedResult<T>` — plain `Box<dyn Error + Send + Sync>`, no
anyhow/thiserror.

## Tests

[`tests/token.rs`](tests/token.rs), [`tests/policy.rs`](tests/policy.rs)
and [`tests/guard.rs`](tests/guard.rs) cover the token authority and
verification, the policy store and generator matrices, and the guard's
decision paths — the guard's end-to-end behavior against the real
service is proven in `aioverload-iam-server`'s API suite and in every
embedding service's own integration tests.

## License

Apache-2.0.
