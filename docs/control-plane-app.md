# Control plane (`aioverload-app`) — M1 operations and v0 contract

`aioverload-app` is the control-plane artifact defined by ADR-0038 as
revised by ADR-0039. It composes IAM, launcher, Flow workflows, Factory
workitems, official GitHub connector, presentation-only Portal and sandbox
as **libraries**, and owns one cross-domain application process:
`LaunchDefinedAgent` (`crates/aioverload-app/src/use_cases/launch.rs`) over
DBOS `=0.6.0`.

`aioverload-harness` remains a separately deployed runtime and calls the
app's guarded sandbox API with delegated caller identity. Only
`aioverload-app` holds Docker credentials (through
`aioverload_sandbox::runtime::RuntimeBackend`).

## v0 clean-break contract (user-directed deviation, 2026-12-11)

The user directed a **clean break** for v0: **no legacy or
backward-compatibility layer**, no translation shims, no parallel old/new
runtime APIs and no supported legacy-daemon/direct-path target claim.

Concretely, in M1:

- **One HTTP router per domain crate.** Each hosted domain crate exposes a
  single `router(..., read_only: bool)` serving only its own business
  routes (`/v0/...`, `/webhooks/github` + `/webhooks/github/verify`, or `/`
  + `/assets/*`). Per-module `/healthz` and `/openapi.json` handlers and
  `guard::public_routes()` bypass lists were **deleted**, not kept as
  aliases. Public `GET /healthz`, `GET /openapi.json` and
  `GET /v0/openapi/{module}` are owned exclusively by `aioverload-app`;
  any module declaring those paths in OpenAPI fails composition with an
  explicit collision error.
- **Single command-port path on worker-requiring HTTP writes.**
  `launcher::http::AppState` and `workflows::http::AppState` hold a required
  `Arc<dyn RunCommandPort>` / `Arc<dyn WorkflowCommandPort>` — never an
  `Option` with an in-handler fallback branch:
  - co-located `api` + `worker`: `LaunchDefinedAgent`'s direct HTTP path
    forwards the verified caller's bearer **in memory only** into the
    launcher's normal journaled get-or-create path (`Launcher::launch` /
    `stop`). Delegation, environment ownership (`service_owned_env = false`)
    and `AgentDeployment` bridge compositions stay caller-owned. An HTTP
    `stop` uses that bearer to destroy a caller-owned environment; background
    finalize/reconcile uses the ADR-0020 §4 org-admin teardown leg
    (`sandbox.service_token`). Flow writes call `Ops` directly in process;
  - split `app-api`: `JetStreamRunCommands` / `JetStreamWorkflowCommands`
    mint IAM's short-lived (≤ 60 s), subject+payload-bound command proof
    (`POST /v0/command-proofs`) with the caller's in-memory bearer. The
    bearer itself never crosses JetStream and is never persisted in DBOS.
    Proofs never carry roles (ADR-0016): for a direct human publisher the
    worker's guard loads fresh roles through IAM's existing
    `GET /v0/principals/{id}` self-read (presenting the proof itself as the
    credential), so `org-admin` works on owner-or-admin commands and role
    revocations/disables bite on the next command; machine proofs and
    delegated agent chains never carry roles. The worker's `CommandHandler` uses the verified human
    principal as run/execution owner, starter, decider and stop/signal/cancel
    actor — so `owner_id` and `create_request_hash` are identical across
    modes. Because no bearer crosses the bus, `LaunchDefinedAgent` (DBOS)
    drives the pipeline with the service token (`service_owned_env = true`,
    service-created environment torn down with that service credential)
    while the verified human remains `owner_id`. `AgentDeployment`
    compositions are refused fail-closed on the split/DBOS path.
    Flow definition publish stays a synchronous local `Ops` store write;
  - standalone binaries (retained only so `stack/Dockerfile` and existing
    `CARGO_BIN_EXE_*` suites still build until M2 retires them) and
    in-process test stacks pass the direct `Launcher` / `Ops` adapter.
- **Deterministic launch arbitration and signal delivery.**
  `LaunchDefinedAgent` starts DBOS with `WorkflowIdReusePolicy::Reject`,
  re-reads DBOS's recorded input after `start_with` (and on
  `WorkflowIdInUse`/`ConflictingWorkflow`) before awaiting — a different
  full non-secret input is `409 Conflict`, never adopted — then awaits the
  outcome and reads the **current** `RunRecord` from the launcher's store.
  The launcher's `BeginCommand` verdict (`Executed` vs `Replayed`) rides the
  command reply's `replayed` flag so exactly one concurrent/sequential
  create answers `201` and duplicates answer `200`, with no racy HTTP
  pre-check. `JetStreamWorkflowCommands` uses a fresh `Uuid::now_v7()`
  command id per `signal` invocation (two identical signals at separate wait
  steps both execute) and keeps deterministic ids for `start`/`cancel`/
  `decide`. `EventBus::publish_command_await_reply` skips unrelated replies
  on shared reply subjects under one overall deadline.
- **Lazy Docker client.** `Orchestrator::connect` builds bollard's default
  client without dialing any socket at assembly (`api`-only and `passive`
  boots need no Docker engine); the engine API version is negotiated once on
  the first runtime operation, which fails honestly if no engine answers.
- **`workitems::ops` stays the sole Story orchestrator.** It keeps its one
  outbound Flow client (`StartClient` over journaled JetStream commands
  with deterministic envelope ids) in every mode — no second in-process
  Story→Flow path was added. There is no `use_cases/factory.rs`, no fake
  `/v0/agent-definitions` or `/v0/tools` route, no MCP gateway, no
  Kubernetes backend and no M3/M4 migration.
- **Passive mode is lifecycle/data protection only.** It gates every
  background writer/worker while another owner holds a store; it is not a
  compatibility API and claims no active-active HA.

## Roles: `api` and `worker`

| Role | Starts | Never starts |
|---|---|---|
| `api` (`roles.api = true`) | Guarded `/v0` routers, Portal assets, public `/healthz`, `/openapi.json`, `/v0/openapi/{module}`, read-only DBOS client (`dbos::Client`) for execution/step reads, synchronous local invariant writes | DBOS executor/recovery/dequeue loops, NATS consumers, boot/periodic reconcilers, sandbox GC, retention sweeps, IAM audit subscriber or admin bootstrap when passive |
| `worker` (`roles.worker = true`) | `LaunchDefinedAgent` DBOS executor (`app_name = "aioverload-app"`), Flow interpreter DBOS executor (`app_name = "aioverload-workflows"`), shared JetStream durable consumers, launcher boot reconciler, workitems reconciler, sandbox GC, opt-in retention sweeps, IAM audit subscriber/bootstrap | HTTP listener when `roles.api = false` |

Both roles run in one process locally (`roles.api = true`,
`roles.worker = true`). When split, run `aioverload-app` with
`--set roles.worker=false` (`app-api`) and `--set roles.api=false`
(`app-worker`), pointing the worker's `*.iam_url` / `launcher.sandbox.url`
/ `workflows.launcher.url` / `workitems.workflows.url` at the `app-api`
base URL. On a fresh database, start `app-worker` (or let it finish its
first assembly) before `app-api`: the worker owns DBOS schema migrations,
while `app-api`'s `dbos::Client` is a non-migrating guest that refuses an
unmigrated system schema.

Each DBOS executor keeps DBOS 0.6.0's stable instance identity (`DBOS__VMID`,
default `"local"`): `launch()` re-enqueues only `PENDING` rows stamped with
that `executor_id` for its own `app_name` + `app_version`, so restarting an
instance recovers its crashed work. Give concurrent replicas distinct
`DBOS__VMID` values; fleet-wide dead-replica fencing is M3, not M1.

## Per-module `passive` / `active` modes

Every module defaults to **`passive`** (`modules.<name>.mode = "passive"`):

- **Passive**: no migrations, no Cedar sync writes, no admin bootstrap, no
  audit subscriber, no NATS consumers, no DBOS executor/recovery, no
  launcher boot reconciler, no workitems reconciler, no sandbox GC, no
  retention sweeps. Only read-only `GET` routes are mounted, plus IAM's
  public `POST /v0/tokens/exchange` door and the connector's side-effect-free
  `POST /webhooks/github/verify`. Write routes return `404`/`405`.
- **Active** (`modules.<name>.mode = "active"`): the app owns the domain's
  writes and (with `roles.worker = true`) its background workers. Enable
  only on an isolated/disposable/snapshot store, or after the previous
  owner has fully drained and stopped.

`passive` is a one-time data-protection gate, **not** an HA mechanism.
M1 claims **no active-active HA** (per-run leases/fencing, cross-replica
live replay, same-transaction outbox and concurrent DBOS recovery are M3)
and **no Story→PR parity/cutover** (M2).

## Operating against disposable local infrastructure

`crates/aioverload-app/config.example.toml` contains synthetic values only
(never point it at a live store). For a throwaway local run:

1. Start disposable Postgres (`postgres:16-alpine`, `POSTGRES_PASSWORD=postgres`,
   `max_connections=400`) and NATS (`nats:2-alpine -js`) containers on
   ephemeral loopback ports, create databases `iam`, `launcher`,
   `workflows`, `workitems`, `sandbox`, `connectors`, `harness`, and
   generate a throwaway Ed25519 token key pair.
2. Create the app's machine identity (`app-service`) with scopes
   `events.agent` + `events.run` (the strict-superset delegator for
   `LaunchDefinedAgent` pipeline legs) and set its token as
   `LAUNCHER_SANDBOX__SERVICE_TOKEN` (also inherited by
   `workflows.iam.service_token` and `workitems.iam.service_token`). Grant
   it `org-admin` when the deployment serves direct co-located human HTTP
   launches: ADR-0020 §4's forced cleanup of caller-owned environments on
   background finalize/reconcile rides that org-admin teardown leg (split
   service-owned environments are owned by `app-service` itself).
3. Run `aioverload-app --config <file>`. With `roles.api = true`, the app
   binds `http.bind` (default `127.0.0.1:8960`) and fills unset co-located
   module URLs with `http://127.0.0.1:<port>`.
4. Boot `aioverload-harness` separately with a model profile whose
   `base_url` points at your model endpoint (or a local scripted Responses
   API double) and `tools.sandbox_url` pointing at the app's base URL; set
   `LAUNCHER_HARNESS_API__URL` to the harness URL.

## Stack healthchecks

Because domain routers no longer serve `/healthz` or `/openapi.json`,
`stack/compose.yml` probes the served face directly: guarded routes expect
`401` from the IAM guard (proving the server is up and enforcing auth),
the connector probes `POST /webhooks/github/verify` expecting `401`
(missing HMAC), and the Portal probes `GET /` expecting `200`. The
separately deployed `harness` keeps its own `/healthz`.
