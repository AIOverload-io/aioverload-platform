# aioverload-iam-server

The IAM domain library of the AiOverload platform, hosted in process by
[`aioverload-app`](../aioverload-app): the only door in (token exchange),
the authority every module and the harness verify against. The core library
lives in the sibling crate [`aioverload-iam`](../aioverload-iam)
(principals, tokens, keys, Cedar, the guard); this crate provides the
assembly (`bootstrap::IamModule`), the guarded router and workers —
SQL-first Postgres behind it, the audit trail in it, and the Cedar policy
generator fed by route contracts.

## The API (v0, unstable)

| Endpoint | Access | Who |
|---|---|---|
| `POST /v0/tokens/exchange` | public | the only door in: argon2id proofs, per-origin rate limiting, short-lived tokens, every attempt audited; a machine signs in with its API key, an agent may name its `delegation_id` to act through it (the chained exchange) |
| `POST /v0/delegations` | signed-in | a human or machine principal delegating a strictly smaller subset of its own scopes — an agent is never a delegator (ADR-0030: a v0 delegation has exactly one level; the refusal is an audited 400) |
| `GET /v0/delegations/{id}` | signed-in | the delegator, the delegated agent, or org admins — the introspection route consumers call to verify a chain |
| `POST /v0/delegations/{id}/revoke` | signed-in | the delegator or org admins (never the agent) — idempotent, first writer wins |
| `POST /v0/nats-credentials` | signed-in | org admins, or a service for its own principal — scoped credentials whose subject permissions derive from the principal's scopes |
| `POST /v0/command-proofs` | signed-in | any principal, for itself only: a ≤60 s proof binding the exact NATS command subject (`aud`) and the payload hash (ADR-0016) |
| `POST /v0/deployment-credentials` | signed-in | org admins or a `deployment-provisioner` service (or the caller itself): provision one per-deployment NATS credential binding (ADR-0021) — d1 for an external agent, d2 derived from a delegation |
| `POST /v0/deployment-credentials/{id}/renew` | public | the possession proof authenticates: the current user JWT plus a stable-seed signature, rate-limited and audited |
| `POST /v0/deployment-credentials/{id}/revoke` | signed-in | the binding's owner, org admins or a `deployment-provisioner` service — revokes the binding and the d2 delegation, pushes the account revocations |
| `GET /v0/principals` | signed-in | org admins |
| `POST /v0/principals` | signed-in | org admins |
| `GET /v0/principals/{id}` | signed-in | org admins, or the principal itself |
| `POST /v0/principals/{id}/roles` | signed-in | org admins — revoking `org-admin` from the last enabled org-admin is refused `409`, audited (the same advisory-lock last-admin guard as the disable) |
| `POST /v0/principals/{id}/disable` | signed-in | org admins — the mid-life identity cut, idempotent; the exchange refuses the principal and every guarded decision of a still-valid token fails from the next read; a self-disable and the last enabled org-admin are refused `409`, audited |
| `POST /v0/principals/{id}/enable` | signed-in | org admins — the restoration, idempotent |
| `POST /v0/api-keys` | signed-in | org admins — the key is printed once, only an argon2id hash is stored |
| `POST /v0/api-keys/{id}/revoke` | signed-in | the key's principal or org admins — idempotent, first writer wins; the exchange denies the key from its next attempt |
| `GET /v0/audit` | signed-in | org admins — the queryable trail |

Every route runs behind the iam guard with its declared contract. The
OpenAPI document is assembled in process (`openapi::api_doc_json()`) and
served publicly by `aioverload-app` at `/openapi.json` and
`/v0/openapi/iam`; the committed baseline lives in the sibling iam crate
([`contracts/openapi.json`](../aioverload-iam/contracts/openapi.json)),
drift-gated by this crate's tests.

## The model in brief

Humans, machines and agents — authority is roles (coarse administrative
hats, read fresh at every decision) and scopes (the fine-grained units a
delegation mints subsets of and NATS credentials derive subjects from).
Agents never hold authority of their own: a delegation cuts an agent that
acts on behalf of its delegator with a strictly smaller scope subset, cut
by the delegator or an admin, revocable, honored fresh on every path. The
full vocabulary (tokens, keys, ownership, the guard contract, the Cedar
generation story) is documented in the
[`aioverload-iam`](../aioverload-iam) crate.

## Deployment credentials (ADR-0021)

One binding per launcher-generated `deployment_id`, first-writer-wins,
public metadata only — never a seed, a JWT or an API key in the row
(migration `0002`): the stable nkey seed stays with the deployment
(bridge memory only), user JWTs are re-minted from the stored public key,
and a d2 agent API key is an ordinary `api_keys` row. Ownership is
derived, never caller-asserted: a d1 binding's owner is the verified
caller (or the owner a `deployment-provisioner` service names), a d2
binding's owner is always the delegation's delegator. The exact subject
allow lists are computed server-side from the deployment id, the shape and
the session coordinate — no caller ever supplies a subject list. Renewal
is public because the possession proof authenticates; revocation is the
cut, pushed to the account's revocations list.

## The audit trail

Every decision and issuance — allow, deny, delegated, revoked — is an
audit event on `iam.v0.audit.*` in the common envelope of
[`aioverload-events`](../aioverload-events). The server commits the
`audit_events` row and its `iam_outbox` row in the same Postgres
transaction (durable; the guard fails closed when it cannot), and the
worker's outbox relay publishes it to the `IAM_AUDIT` JetStream stream
at-least-once (deduplicated by event id within the stream's 15-minute
window). A durable JetStream consumer (`iam-audit-writer`) on
`iam.v0.audit.>` persists other services' audit events into the same
queryable store behind `GET /v0/audit`.

Retention (ADR-0027 §7) is optional, off by default and
decision-independent: the trail is a sink, never an input — no guard
decision, ownership resolution or delegation check reads `audit_events` —
so purging old rows never changes a decision. `[audit_retention]`
(`enabled` default `false`, `max_age_days` with a one-year floor,
`batch_size`, `interval_secs`): with the default config no row is ever
deleted, the first pass runs only after one full interval, and the sweep
is bounded and honestly logged.

## SQL-first Postgres

Queries live in [`queries/*.sql`](queries), compile-time checked by sqlx
against the schema in [`migrations/`](migrations), with the offline cache
committed under `.sqlx/` (CI boots the iam schema on a fresh Postgres and
runs `cargo sqlx prepare --check` against it):

- `0001_init.sql` — the model: principals, roles, scopes, delegations,
  API keys, the Cedar tables, the `scope_subjects` mapping (data, seeded)
  and the audit trail;
- `0002_deployment_credentials.sql` — the ADR-0021 bindings (public
  metadata only);
- `0003_delegation_reader.sql` — the least-privilege `delegation-reader`
  service role: a service that validates assignments (workitems) reads
  delegation metadata through the existing introspection route — never an
  org-admin, never a write.

To regenerate the cache after a query change: start a Postgres with the
migrations applied, then from this crate's directory:

```sh
DATABASE_URL=postgres://... cargo sqlx prepare
```

## Running

```sh
# run the hosting control plane (IAM_ env maps onto its [iam] section)
cargo run -p aioverload-app -- --config crates/aioverload-app/config.example.toml

# regenerate the committed contracts — writes the sibling iam crate's contracts/
UPDATE_CONTRACTS=1 cargo test
```

Day-one bootstrap: when no `org-admin` exists at boot, the app creates
the human principal `admin` from `bootstrap.admin_password` (default
documented in the config, loudly warned, change it in any real deployment).
Token signing keys are config (`token.signing_key` /
`token.signing_public_key`, base64); without them an ephemeral key is
generated with a loud warning — tokens die with the process. The rest of
the surface: `http.bind`, `db.url`, `token.ttl_seconds`,
`policy.reload_seconds`, `exchange.rate_limit_per_minute`,
`delegation.max_ttl_seconds`, `nats.url` (with the optional static bus
identity `nats.user`/`nats.password` — or `nats.credentials_file`, never
both), `nats_creds.ttl_seconds`,
`command_proof.max_ttl_seconds` (at most sixty), the operator-mode custody
section and `[audit_retention]`.

## Tests

Unit tests everywhere; [`tests/api.rs`](tests/api.rs) runs the real
router over HTTP against real Postgres and NATS (testcontainers) —
sign-in and rate limiting, the guard's denials (including undeclared
routes), delegation scopes and revocation biting at the next decision,
the chained exchange, scoped NATS credentials, command proofs bound to
their caller, subject and payload, the audit loop over the bus, the
api-key revocation and the principal disable/enable lifecycle (the
domain-boundaries follow-ups F1/F2), and
[`tests/deployment_credentials.rs`](tests/deployment_credentials.rs)
covers the ADR-0021 provision/renew/revoke paths. CI runs the tests with
`SQLX_OFFLINE=true` against the committed cache.

## License

Apache-2.0.
