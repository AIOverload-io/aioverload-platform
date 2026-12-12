# aioverload-app

The AiOverload control-plane artifact (ADR-0038 as revised by ADR-0039).
One binary composes the existing domain crates as **libraries** and owns
**composition + cross-domain application orchestration**, without
duplicating domain invariants:

- hosted libraries: `aioverload-iam-server`, `aioverload-launcher`,
  `aioverload-workflows`, `aioverload-workitems`,
  `aioverload-connectors` (official GitHub connector), `aioverload-portal`
  and `aioverload-sandbox`;
- `aioverload-harness` stays a separately deployed runtime;
  `aioverload-bridge` stays the per-run sidecar;
- each domain keeps its own Postgres pool, tables, migrations, `.sqlx`
  cache, Cedar baseline and OpenAPI baseline. There is no cross-domain SQL,
  no destructive database merge and no edit to applied migrations;
- Story assignment/decision orchestration stays solely in
  `workitems::ops` (no `use_cases/factory.rs`), calling Flow through the
  typed `workitems::start::FlowCommandPort`: `src/flow.rs`
  (`LocalFlowCommands`) runs Flow's shared `CommandGuard::process` +
  `CommandHandler` pipeline in process when `api` + `worker` are co-located,
  minting a fresh ≤ 60 s IAM command proof per call (same Cedar, owner
  resolution, audit, disabled check, deterministic ids, `command_journal`
  and reply subject, with no loopback HTTP or self-NATS), while split
  processes keep the JetStream `StartClient`;
- `aioverload-workflows` stays the only generic JSON workflow interpreter.

## Application use case: `LaunchDefinedAgent`

`src/use_cases/launch.rs` registers the typed DBOS `=0.6.0` workflow
`launch_defined_agent` under the app's own DBOS application name
(`aioverload-app`, distinct from `aioverload-workflows`):

1. `resolve` validates the current launcher `LaunchRequest` against the
   harness/profile catalog and validates the backend-neutral
   `RuntimeSpec` **before** any environment is created;
2. `launch` invokes the launcher's existing journaled pipeline under the
   deterministic `run_id` (also the DBOS workflow id) with the app's
   service credential — the same discipline as the NATS command face, so
   no caller bearer token is persisted in DBOS. Retries and recovery replay
   the launcher's journal: one workflow id produces at most one run and one
   environment.

On the co-located HTTP face, `LaunchDefinedAgent`'s `RunCommandPort` uses
the caller's in-memory bearer to drive the launcher's normal journaled
`Launcher::launch`/get-or-create path directly (caller-owned environment and
delegation legs, no DBOS workflow). On the split NATS face
(`launcher.v0.run.*.cmd.*`), no bearer crosses the bus: the `worker` role's
command handler invokes the DBOS `LaunchDefinedAgent` process above with
the service pipeline credential. Both modes key on the same deterministic
`run_id` and share the launcher's `run_commands` journal, so ownership,
conflict checks and `201`/`200` replay semantics stay identical. M1 resolves
against the current launcher catalog; pinned `AgentDefinition` snapshots
arrive in M4, and M1 exposes no `/v0/agent-definitions` or `/v0/tools` route.

## Roles (`api` and `worker`)

| Role | Runs | Never runs |
|---|---|---|
| `api` | Guarded `/v0` HTTP routes, Portal assets, public `/healthz`, `/openapi.json`, `/v0/openapi/{module}`, reads and synchronous local invariant writes | DBOS recovery/executors, NATS consumers, reconcilers, GC/retention, audit subscriber |
| `worker` | DBOS `LaunchDefinedAgent` + Flow interpreter executor (with recovery), shared JetStream durable consumers, boot/periodic reconcilers, retention/GC sweeps, Docker runtime controller | Public HTTP face when `roles.api = false` |

Locally both roles run in one process (`roles.api = true`,
`roles.worker = true`): `POST /v0/agents` calls `LaunchDefinedAgent`
directly in process with the same deterministic ids and journal semantics.
When split (`app-api` with `roles.worker = false`, `app-worker` with
`roles.api = false`), `app-api` hands worker-requiring effects (run
create/stop, workflow start/signal/cancel/approval) off over the
existing guarded, journaled JetStream commands and awaits durable
acceptance plus the correlated reply.

## Per-module `passive` / `active` mode

Every hosted module defaults to **`passive`** (safe store protection while
another owner holds a live store; the M2 Compose stack sets every module to
`active` because `app` is its single owner):

- **`passive`**: no migrations, no Cedar sync writes, no admin bootstrap,
  no audit subscriber, no consumers, no DBOS executor/recovery, no boot
  reconciler, no GC/retention sweeps. Only explicitly read-only `/v0`
  routes are mounted, plus IAM's public `POST /v0/tokens/exchange` door
  and the connector's side-effect-free `POST /webhooks/github/verify`.
- **`active`**: the app owns the domain's writes and (with `worker`) its
  background workers. Only enable on an isolated/snapshot store or after
  the previous owner has fully drained and stopped (M2 cutover).

`passive` is a one-time cutover mechanism, not an HA posture. **M1/M2 do not
claim active-active HA** (per-run leases/fencing, cross-replica live replay,
transactional outbox and concurrent recovery proofs are M3). **M2a** proves
the simulated Story→PR vertical (`tests/factory.rs`: happy path, review
retry, empty change-set, unauthorized/owner-only matrix + audit, mid-run
cancel, idempotent redelivery, commit-before-start and mid-run crash/restart
recovery, secret scans and zero Docker residue) over disposable snapshot
databases (current migrations + representative fixtures; no live data copy).
**M2b** proves the same app-driven vertical against the **real Kimi endpoint
and real GitHub App** on `AIOverload-io/factory-smoke`
(`tests/live_factory.rs`, opt-in `#[ignore]`, 4/4 scenarios passed
2026-12-12). The M2 single-owner cutover retired the hosted standalone
entrypoints (`src/main.rs` wrappers and the `github-connector` bin): the
Compose stack (`stack/`) runs one `app` process (`api` + `worker`, all
modules `active`) plus the separately deployed `harness` — see
`docs/control-plane-app.md` and `stack/README.md`.

## Runtime seam

`aioverload-sandbox::runtime` defines `RuntimeSpec` and the object-safe
`RuntimeBackend` port over the existing Docker orchestrator
(`DockerRuntime`). Only the app process holds Docker credentials; the
harness reaches the guarded sandbox HTTP API with delegated caller
identity. No Kubernetes dependency is selected in M1.

## Running locally

```text
aioverload-app --config config.example.toml
```

See `config.example.toml` and `docs/control-plane-app.md` at the workspace
root for configuration layering (`APP_` plus the daemons' existing env
prefixes), synthetic disposable-infra setup, and passive vs active
operation.
