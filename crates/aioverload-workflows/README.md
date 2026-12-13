# aioverload-workflows

Durable workflow orchestration for the AiOverload platform (ADR-0018):
versioned `WorkflowDefinition`s as data, one generic interpreter, a guarded
dual-face HTTP + NATS API, approvals on iam, and effects via guarded
journaled NATS commands.

## The engine: DBOS Transact Rust 0.6.0 (exact-pinned)

The engine is [`dbos`](https://crates.io/crates/dbos) **0.6.0, exact-pinned**
(`dbos = "=0.6.0"`): MIT, `rust-version 1.97` (the org MSRV 1.97.1), a
library over the platform's existing Postgres — no new service to operate.
Its `dbos` schema is the **sole execution-state authority** (ADR-0018 §3);
this service owns only immutable definitions, the execution ownership
projection, approval tasks and the command journal — never a competing
execution store.

**Pre-production risk (accepted for v0, ADR-0018 decision 7):** dbos 0.6 "isn't
yet supported for production use; its API may still change in breaking ways
between releases", and below 1.0 every minor bump is breaking. Mitigations:
the exact pin, no in-flight migration between engines ever, and every dbos
bump reruns the scenario matrix (`tests/scenarios.rs`) before adoption.

There is **no `WorkflowEngine` trait and no second adapter**: one generic
interpreter (`src/interpreter.rs`, a single registered DBOS workflow) executes
the pinned JSON definitions; every engine touch is behind it and the
`src/engine.rs` read facade, and no engine type appears in the public
contracts.

The execution views expose a **public status vocabulary, never an engine
token**: terminal `completed`/`failed`/`rejected`/`timed_out`/`cancelled`,
non-terminal `running` (every live engine state — queued, claimed, waiting,
sleeping — is the one word: the public face answers only "is it over, and
how"; the engine's raw token stays in the technical `engine_status` field).
A `workflows.v0.execution.completed` terminal fact is committed to
`workflows_outbox` for every terminal execution — naturally finished ones
from the interpreter's last journaled step, engine-cancelled ones from the
cancel handler under the deterministic `cancel_event_id` — and relayed
at-least-once to the `WORKFLOWS_EVENTS` JetStream stream (the authoritative
`GET /v0/executions/{id}` remains the truth).

## The seven step kinds (ADR-0018 §2)

`agent` (a launcher Run through the launcher run face), `action` (a
deterministic connector call), `wait` (a durable timer or an external event),
`human approval` (a decision assigned to a human principal, guarded and
audited on iam), `condition` (branch on data), `parallel` (fan-out/fan-in as
child executions), `subworkflow` (compose another pinned definition).

Effects ride only the guarded, journaled NATS command path (ADR-0013,
ADR-0016) with deterministic `step_execution_id`/`envelope_id` derivation
(UUIDv5) — an engine retry or recovery re-publishes the *same* envelope, and
the executor's journal (never the transport) deduplicates it.

## Faces (ADR-0013)

- **HTTP** (`src/http.rs`): `POST/GET /v0/definitions…`,
  `POST/GET /v0/executions…`, signals, cancel, approval decisions — every
  route guarded deny-by-default, its action/resource contract committed in
  `contracts/openapi.json`.
- **NATS** (`src/commands.rs`): the same operations as durable commands on
  `workflows.v0.*.*.cmd.>`, replies on `workflows.v0.<kind>.<id>.evt.reply`,
  contracts committed in `contracts/commands.json`.

Both faces share one operation layer (`src/ops.rs`), one Cedar baseline
(generated from the same contracts), fresh owner resolution (ADR-0012) and
one audit trail.

## The action step and the connector lane (ADR-0022 §6, §8)

An `action` step reaches its connector through the generic action wire
(ADR-0023 §4; the wire types live in `aioverload-events` with the identical
JSON shape, converted at the effects boundary): the command rides the
connector-segment subject
`workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`, and the
correlated outcome — success or a deterministic error, never an engine
retry — mirrors on `workflows.v0.action.<connector>.<step_execution_id>.evt.completed`.
The connector segment scopes each connector to its own exact subject
subtree, so streams, durables and transport ACLs stay per-connector; the
outcomes land on the effects stream (`WORKFLOWS_EFFECTS`, Limits
retention, filter `workflows.v0.action.*.*.evt.completed`).

String values in an action's `params`, the agent step's `prompt` and the
workspace spec's fields may reference the execution view with
`${dotted.path}` templates (ADR-0022 §8): a whole-string reference
substitutes the typed value, an embedded one stringifies, `$${` escapes,
and a missing path fails the step deterministically before any effect.

## The agent step and the launcher

An `agent` step publishes the launcher run face's create command carrying
the ADR-0017 workflow references (`job_id`, `workflow_execution_id`,
`step_execution_id`) — the launcher accepts all three on both its create
faces. The step drives the run to its terminal state: the
`run.v0.completed` lifecycle event is the fast path, and every attempt
reconciles against the launcher's authoritative run record
(`GET /v0/agents/{id}`, an ordinary service-token read configured as
`launcher.url`) so a completion missed between attempts or during a
restart is recovered. The real end-to-end path is proven in the launcher's
`workflow_acceptance` suite; this repo's scenarios cover the wire contract
against a test double.

The terminal outcome captures the run's **last assistant text** through
the launcher's guarded output route (ADR-0022 §8) — the step's answer
without a second face — and, for a succeeded run, the **change-set
artifact's object-store key** (ADR-0026 §3): the step's optional
`workspace` spec asks the launcher for the workspace hand-off — a seeded
snapshot in (`seed_key` + `seed_sha256`), a collected change-set out
(`change_set_path`), every field templatable with the prompt's rules.
The generic capability suites (`tests/generic_capabilities.rs`) prove
the segmented routing and the text capture against the real service,
Postgres+DBOS, NATS and iam.

## Develop

Requires Docker (testcontainers) and the Rust 1.97.1 toolchain.

```sh
# unit tests + contract drift tests (no Docker; one fixture test reads the
# sibling iam crate's committed contract, ../aioverload-iam/contracts/openapi.json)
cargo test --lib

# regenerate the committed contracts after changing routes or commands
UPDATE_CONTRACTS=1 cargo test --lib

# the sqlx offline cache. The committed .sqlx/ covers only THIS crate's own
# queries (the own schema); iam-server's macros use iam-server's own
# committed cache. A regeneration with DATABASE_URL set needs a dev Postgres
# carrying both schemas, because iam-server's macros then also check online:
# this crate's migrations via `sqlx migrate run`, iam-server's applied
# out-of-band with psql — both crates number from 0001, so one
# _sqlx_migrations history cannot hold both (see ci.yml).
cargo sqlx prepare

# the integration suites (real Postgres+NATS+IAM, the module composed in
# process over bootstrap::WorkflowsModule, killed and restarted; bounded
# threads — the stacks are heavy)
cargo test --test api -- --test-threads=2
cargo test --test scenarios -- --test-threads=2
```

## Layout

- `src/definition.rs` — the definition contracts (7 kinds) + validation
- `src/contracts.rs` — the dual-face request/response vocabulary
- `src/interpreter.rs` — the one generic DBOS workflow
- `src/engine.rs` — the only engine-type boundary (boot, start, query)
- `src/effects.rs` / `src/agent.rs` — the action and launcher-run clients
- `src/ops.rs` — the operation layer both faces share
- `src/http.rs` / `src/commands.rs` — the two faces
- `src/guard.rs` — the consumer-side guard (the org reference pattern)
- `src/store.rs` — SQL-first own state (definitions, projection, approvals,
  journal)
- `migrations/`, `queries/`, `.sqlx/` — the SQL-first schema and cache
- `contracts/` — the committed OpenAPI, command and Cedar artifacts
- `tests/` — the real integration suites (the terminal doubles are clearly
  named test doubles behind the real guard and journal)
