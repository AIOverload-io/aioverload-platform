# Control plane (`aioverload-app`) — M1/M2a operations, v0 contract and M2b runbook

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
  - in-process test stacks pass the direct `Launcher` / `Ops` adapter (the
    hosted standalone binaries were retired in the M2 cutover, ADR-0040).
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
- **`workitems::ops` stays the sole Story orchestrator.** It commits the
  domain transition plus deterministic Job/execution/attempt ids, then calls
  Flow through one typed app-wired port,
  `workitems::start::FlowCommandPort` (`start_workflow` /
  `cancel_execution` / `service_token`), owned by `aioverload-workitems` with
  **no Cargo dependency on `aioverload-workflows`**:
  - **Co-located `api` + `worker`** (with active workitems and workflows):
    `aioverload_app::flow::LocalFlowCommands` runs the **same guarded
    pipeline** as the durable NATS consumer
    (`WorkflowsModule::command_pipeline` → `CommandGuard::process` +
    `CommandHandler`) directly in process — no loopback HTTP and no self-NATS
    command hop. Each call mints a fresh ≤ 60 s, subject+payload-bound IAM
    command proof with the in-memory service token through IAM's real
    `POST /v0/command-proofs` door, so proof verification, fresh owner
    resolution, Cedar, allow/replay/deny audit (`workflows.executions.start`
    / `workflows.executions.cancel`), disabled-principal refusal and the
    single `command_journal` reservation are identical on both transports.
    It carries the exact deterministic `ids::start_envelope_id(execution_id)`
    / cancel envelope id, `job_id`, `correlation_id`, `initiator_id` and
    input, and attaches the canonical
    `workflows.v0.execution.<id>.evt.reply` subject so a later JetStream
    duplicate replays the recorded reply identically. A Final executed `Err`
    maps to `CancelError::Refused`; a transient failure (`CommandFlow::Transient`)
    or a refused proof mint maps to `CancelError::Transport`.
  - **Split `app-api` / `app-worker`**: the existing `StartClient` over
    guarded, journaled JetStream commands (≤ 60 s IAM command proof, 5 s
    start/cancel bounds) is unchanged.
  - There is no `use_cases/factory.rs`, no fake `/v0/agent-definitions` or
    `/v0/tools` route, no MCP gateway, no Kubernetes backend and no M3/M4
    migration.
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
M1/M2a claim **no active-active HA** (per-run leases/fencing, cross-replica
live replay, same-transaction outbox and concurrent DBOS recovery are M3).
M2a proves the simulated Story→PR vertical on **disposable snapshot
databases**; M2b proves the live vendor vertical on `AIOverload-io/factory-smoke`
(below); and the M2 cutover makes `aioverload-app` the single Compose owner
with every module `active` (standalone entrypoints retired).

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

Because domain routers no longer serve `/healthz` or `/openapi.json`, the
`app` container's healthcheck probes the app-owned composite
`GET http://127.0.0.1:8960/healthz` (which checks all six per-domain pools
plus the NATS bus). The separately deployed `harness` probes its own
`/healthz`, `gateway` runs `traefik healthcheck`, and `postgres`, `nats`
and `seaweedfs` keep their native probes. The deployment smoke additionally
asserts `/openapi.json`, every `/v0/openapi/{module}`, the guarded `401`
faces, the real workflow/sandbox/harness journeys and zero standalone
containers.

## M2a app-driven Story→PR acceptance (simulated vendors)

`crates/aioverload-app/tests/factory.rs` drives the complete Story→PR
vertical through `aioverload_app::App` (co-located `api` + `worker`, plus a
split `app-api` for the JetStream handoff) and the separately deployed real
`aioverload-harness` router/command face:

- **Disposable snapshot databases (honest provenance).** No live Compose
  volume (`aioverload-stack_*`) exists on the development host, so **no copy
  of live user data is claimed**. Each test leases the process-shared
  Postgres + SeaweedFS pair through the existing workitems `SuiteLease`,
  boots its own JetStream-enabled NATS container on an ephemeral loopback
  port, creates seven per-test tagged databases and one per-test S3 bucket,
  applies every domain's **current committed migrations**, and commits
  representative pre-existing fixtures (non-admin reporter + project member,
  project with `platform` repository registered, historical Epic, `done`
  Story with proposal/attempt/activity, completed Flow execution, succeeded
  launcher run, historical `github_snapshots` row). `App::assemble` re-runs
  its idempotent migrations over that snapshot and preserves every
  historical row.
- **Reused harness, no copied orchestration.** The scripted
  `integrated::FactoryModel` / `ImplementScript`, `SuiteLease`,
  `boot_datastores`, `boot_factory_objects` and item helpers are included by
  path from `aioverload-workitems/tests/support/integrated.rs`; the GitHub
  simulator is the single `aioverload-connectors/tests/support/github_sim.rs`;
  the app's `TestInfra` and `serve_harness` provide IAM/service provisioning
  and the real harness wired to the app's guarded sandbox API.
- **Isolation and single-owner proof.** Every test owns a dedicated NATS
  server (fixed stream/durable names cannot cross-deliver), a unique S3
  bucket, unique Docker run/env UUID names, and checks that zero Docker
  containers/networks/volumes carrying `io.aioverload.managed=true` survive
  teardown. A panic/timeout `Drop` backstop removes every run environment
  recorded in that test's launcher database before the shared Postgres lease
  is released. A split `app-api` and an all-`passive` app booted against the
  same stores start **zero** DBOS executors, consumers or reconcilers.
- **Scenarios covered:**
  1. `m2a_happy_story_to_pr_on_snapshot_with_colocated_port_and_single_owner`
     — snapshot preservation, single-owner gates, co-located Flow port (zero
     `workflows.v0.execution.*` messages on JetStream; deterministic start
     envelope id in `command_journal`), seeded workspace + pristine
     `.aioverload/base`, exact base SHA / `aioverload/change-<publish_seid>`
     branch / `<!-- aioverload:effect:<seid> -->` marker / parent commit /
     added-modified-deleted-untouched diff, change-set artifact + HTTP Range
     `206`, initiator read visibility, owner-only stop `403`, human-only
     decide `403` for the delegated agent, and secret scans across all seven
     databases (including `dbos`, with `bytea` decoded), JetStream payloads,
     S3 objects, model requests, in-sandbox `env` probe and captured logs.
  2. `m2a_review_retry_empty_change_set_and_nats_decide_parity` — first PR,
     blank rejection `400` with no start, concrete review feedback starting
     seq 2 with one new PR per attempt and the first branch untouched, plus
     an empty change-set (head tree == base tree, empty `files`/`deletions`
     manifest) driven over the real NATS `decide` face with duplicate start
     envelope replay.
  3. `m2a_unauthorized_matrix_owner_only_stop_and_mid_run_cancel` —
     outsider `403` on item/assign/execution/run/stop, project member read
     allowed and non-cancel transition denied + audited, owner-only
     run stop / execution cancel `403` + audited, deterministic mid-run
     cancel (execution `cancelled`, run `stopped`, exact environment
     destroyed, zero branch/PR, cancel envelope replay deduplicated to one
     journal row, exactly one `cancel_settled`, no `cancel_failed`, no
     resurrection across reconciler sweeps).
  4. `m2a_split_jetstream_redelivery_and_crash_restart_recovery` — split
     `app-api` → JetStream `WORKFLOWS_CMD` handoff, duplicate start envelope
     replay (one execution/snapshot/PR), commit-before-start crash (worker
     down → JetStream start times out after the 5 s bound with HTTP 500
     while the decide transaction stays committed → worker restart heals the
     exact `execution_id` to `pr_review`), and mid-run crash/restart (Flow
     workflow left `PENDING` in DBOS, resumed on restart from its
     checkpointed snapshot while the launcher boot reconciler closes the
     dangling run and destroys its environment, Story returns to `in_review`
     with `implementation_failed`, then attempt 2 lands one PR).
  5. `m2a_disabled_service_identity_cannot_start_or_cancel_flow_commands` —
     co-located `workflows.executions.start` and `workflows.executions.cancel`
     allow audits carry the exact `WorkflowExecution::<id>` resource and
     deterministic `command_id`; disabling `app-service` in IAM makes the
     proof mint fail so assign/decide start no execution and record no
     journal row, and cancel never cancels the running execution; re-enabling
     lets the reconciler heal every committed transition.
- **Simulator honesty.** These tests prove AiOverload's orchestration,
  idempotency, diff, authorization/audit and teardown contracts against the
  scripted model and simulated GitHub only. They make **no claim** about real
  Kimi or GitHub vendor behavior.

### Canonical input hashing and transient command recovery (M2a review fixes)

- **Canonical `jsonb`-ordered input hash + DBOS logical fallback (B2):**
  `aioverload-workflows/src/canonical.rs` hashes a structural canonical JSON
  form whose object keys are recursively ordered by `(byte_length, bytes)`
  (matching Postgres `jsonb`, not plain lexicographic order), whose arrays
  keep order, whose `i64`/`u64` integers keep exact digits, and whose floats
  normalize `-0.0` → `0.0` and expand exponents to plain decimal notation.
  When an existing `executions` row carries a different (e.g. pre-fix
  insertion-ordered) `input_hash`, `Ops::start_execution` reads the pinned
  `InterpretInput.input` from DBOS (`Engine::recorded_input`) and accepts the
  replay only if `logical_json_eq` holds — ignoring key order at every depth
  and comparing numbers exactly (`100` == `1e2` == `100.0`, exact `i64`/`u64`
  with no `> 2^53` rounding collision). A genuine difference — or an orphan
  projection row with no authoritative DBOS input — still returns `409
  Conflict`. Stored task inputs and applied migrations are unchanged.
- **Transient engine failures never poison the command journal (B3):**
  `OpError::Transient` (engine start, signal, cancel, and approval delivery)
  bubbles out of `CommandHandler::handle` as
  `events::command_guard::TransientCommandError`. `CommandGuard::process`
  records **no** Final `CommandReply::err` for it: the durable message is
  NAK'd and the `pending` reservation is reclaimed after its lease expires,
  so the **same deterministic envelope** re-executes and heals once the
  engine recovers (registering approvals without duplicating the execution).
  `BadRequest`, `Conflict`, `NotFound` and anti-spoof refusals remain Final.

## M2b live acceptance (EXECUTED 2026-12-12) and cutover runbook

`crates/aioverload-app/tests/live_factory.rs` drives the real
`aioverload_app::App` (co-located `api` + `worker` over disposable snapshot
databases, isolated NATS and Docker scope) with the separately deployed own
harness calling the **real Kimi endpoint** and the official in-process
GitHub connector calling the **real GitHub App** on
`AIOverload-io/factory-smoke` only. It reuses `FactoryInfra::boot_live` /
`RunningFactoryApp`, `integrated::LiveFactoryEnv::from_env()`,
`require_live_repository("AIOverload-io/factory-smoke")` and
`live.model_profile()`. The older `workitems/tests/live_factory.rs` and
`stack_live.rs` remain the standalone-daemon / Compose live suites.

### Safety and credential-custody guarantees

- **Hard repository guard before any effect:** `require_live_repository`
  plus a `gh` preflight (authenticated CLI, exact `full_name`, private repo,
  default branch `main`, pinned `main` head SHA) run before any Docker
  container or vendor call.
- **Provider credential channel:** `KIMI_API_KEY` is read only inside the
  harness daemon's own environment (`ModelRegistry` → `RigProvider` /
  `rig`). The `ours` profile spawns no CLI in the sandbox (`command = ""`,
  `env = {}`), so no provider secret ever enters `run.sh`, JetStream, the
  launcher or the workspace. Live launcher→harness `message_timeout_ms` is
  1,800,000 ms (30 min) and `harness_api.service_token` enables graceful
  session stop on cancel.
- **Bounded external effects:** every scenario serializes on `LIVE_LOCK`,
  verifies its scenario-owned deterministic branch/PR (one open PR, base
  `main`, exact `<!-- aioverload:effect:<seid> -->` marker, head parent ==
  pinned base SHA, exact diff), and merges **only** that PR via `gh api -X
  PUT .../merge` with GitHub's `sha` precondition. Nothing on GitHub is
  deleted or closed and no unrelated repository state is modified.
- **Strict secret and residue scans:** every scenario scans the Kimi key,
  App PEM body line, webhook secret, S3 secret and reporter/admin/service
  bearers, plus credential shapes (`BEGIN PRIVATE KEY`, `ghs_`, RS256 JWT
  prefix, `v4.public.`), across all seven databases (including `dbos` and
  `bytea`), JetStream payloads and headers, S3 keys and objects,
  runner/rollout files, captured app+harness logs, and the live sandbox
  container environment. Every run's exact Docker container/network/volume
  is verified `404` after teardown.

### Prerequisites (environment variables consumed without printing values)

| Variable / tool | Role |
|---|---|
| `AIOVERLOAD_LIVE_GITHUB_APP_ID` | GitHub App id (`6130437`) |
| `AIOVERLOAD_LIVE_GITHUB_INSTALLATION_ID` | App installation covering `factory-smoke` (`190790268`) |
| `AIOVERLOAD_LIVE_GITHUB_PRIVATE_KEY_PATH` | path to the App PEM (read by `LiveFactoryEnv`, never printed) |
| `AIOVERLOAD_LIVE_GITHUB_WEBHOOK_SECRET` | ≥ 8 chars (config + scan marker) |
| `AIOVERLOAD_LIVE_MODEL_BASE_URL` | `https://api.kimi.ai/coding/v1` |
| `AIOVERLOAD_LIVE_MODEL` | `kimi-for-coding` |
| `KIMI_API_KEY` | real Kimi credential (harness daemon env only) |
| `gh` CLI | authenticated with `repo` scope (preflight, verify, merge own scenario PR only) |

### Commands (opt-in, never run in CI)

```sh
# one scenario at a time
SQLX_OFFLINE=true RUST_LOG=info cargo test -p aioverload-app --test live_factory --locked -- \
  --ignored --test-threads=1 --nocapture live_app_happy_story_to_pull_request
SQLX_OFFLINE=true RUST_LOG=info cargo test -p aioverload-app --test live_factory --locked -- \
  --ignored --test-threads=1 --nocapture live_app_review_feedback_second_attempt
SQLX_OFFLINE=true RUST_LOG=info cargo test -p aioverload-app --test live_factory --locked -- \
  --ignored --test-threads=1 --nocapture live_app_empty_change_set
SQLX_OFFLINE=true RUST_LOG=info cargo test -p aioverload-app --test live_factory --locked -- \
  --ignored --test-threads=1 --nocapture live_app_cancel_mid_implementation
```

### Recorded M2b live evidence (2026-12-12, all 4/4 PASS on first run)

| Scenario | Elapsed | Story / executions / run | Real GitHub evidence on `AIOverload-io/factory-smoke` |
|---|---|---|---|
| `live_app_happy_story_to_pull_request` | 70.04 s | Story `01a26a1a-e7d4-7715-807d-42c9b241ab0f`; analysis `e1b89d59-5c39-5bd8-af98-9277a8264bf6`; impl `824305da-03c6-57fe-a4ca-616fdc1531cf`; run `3dccad94-cfca-5e41-8a6f-4caf63ac6cc5`; outsider `01a26a1b-aece-7592-92de-aa474de7ae70` denied + audited | Base `169cef555240530302b994578ea71498ef8fe864`; branch `aioverload/change-d676f3b6-b03c-5a9d-9d71-9e55aca887de`; [PR #22](https://github.com/AIOverload-io/factory-smoke/pull/22) merged `bbd51f1cc5952a09c7e6849cb2ec24017e4bfa11` |
| `live_app_review_feedback_second_attempt` | 96.56 s | Story `01a26a1c-5f43-7142-b850-3ddafef47f48`; attempt 1 `5c1c2f3a-3eec-53a5-9f2e-ae698e24035a`; attempt 2 `b8b16600-b248-502b-800d-420031c0b2e2`; run `01decf41-7251-517d-abc4-abf45fd736b7` | Base `bbd51f1cc5952a09c7e6849cb2ec24017e4bfa11`; [PR #23](https://github.com/AIOverload-io/factory-smoke/pull/23) (`aioverload/change-858d38ec-ffc0-5bb7-b679-9d097f78b8d1`) left **open and untouched**; [PR #24](https://github.com/AIOverload-io/factory-smoke/pull/24) (`aioverload/change-0142e488-1771-5b3d-a5f1-a2376572abba`) merged `97b1f06d876be0c911b516552b336754ab86cd0d` |
| `live_app_empty_change_set` | 55.69 s | Story `01a26a1e-0729-71e8-8739-d06fee8da6c1`; impl `d3747d49-404c-5dcc-9473-c505acec0a91`; run `5dd98d1f-bb0c-5d70-9e92-c5aa2e61ec39` | Base `97b1f06d876be0c911b516552b336754ab86cd0d`; branch `aioverload/change-5debe469-abd7-553f-b38b-23e4cd8cbcdd`; [PR #25](https://github.com/AIOverload-io/factory-smoke/pull/25) (head tree == base tree, zero-file diff, empty `files`/`deletions`) merged `361497cbe5a3bf91a69a64727ae21432a58a5985`; `main` tree unchanged `7c861f9631de28430d232f28d83d7d7e031e0bc8` |
| `live_app_cancel_mid_implementation` | 36.61 s | Story `01a26a1f-4620-75fe-9286-c8342d680573`; impl `4e8fe028-c90f-5370-ade3-1428dc296524` (`cancelled`); run `37e0b71c-901e-50da-8515-2691f9718832` (`stopped`) | Branch `aioverload/change-9ed84cf7-0cbd-5306-b069-bce20fd25903` **never published** (404), zero PRs; cancel command `cb5699cc-f832-5a47-b5b5-1cd33ced2549`; exactly one `cancel_settled`, zero `cancel_failed`, no resurrection |

Total live scenario time: **258.90 s** (4 analysis + 5 implementation real
Kimi runs, 5 real GitHub PRs verified). Post-run read-only `gh api` and
Docker checks confirmed `main` at `361497cbe5a3bf91a69a64727ae21432a58a5985`
(tree `7c861f9631de28430d232f28d83d7d7e031e0bc8`), PRs #22/#24/#25 merged,
PR #23 open, and **zero** residual test containers, networks or volumes.

### M2 single-owner cutover (EXECUTED 2026-12-12)

The cutover completed the single-owner deployment on a fresh, isolated
Compose project (`COMPOSE_PROJECT_NAME`) with synthetic local credentials
only:

- **Topology (`stack/compose.yml`):** six permanent containers —
  `postgres`, `nats`, `seaweedfs`, `app`, `harness`, `gateway`. `app` runs
  both `api` and `worker` with all six modules `active` (`stack/config/app.toml`)
  and is the **only** container mounting `/var/run/docker.sock`. `harness`
  runs non-root without the socket and calls the app's guarded sandbox API
  at `http://app:8960`. The Portal is served by `app-api`; there is no
  Portal container and no standalone IAM/launcher/workflows/workitems/
  sandbox/github-connector container.
- **Preserved per-domain boundaries:** each domain keeps its own database,
  role, migrations and pool (`stack/postgres/initdb.sh`) and its own NATS
  user/ACLs (`stack/nats/nats-server.conf.template`). Co-located
  `workitems → Flow` rides `LocalFlowCommands`, so the `workitems` NATS
  identity no longer publishes `workflows.v0.execution.*.cmd.>` or
  subscribes `workflows.v0.execution.*.evt.reply`.
- **Clean break (ADR-0040):** removed `iam-server/src/main.rs`,
  `launcher/src/main.rs`, `workflows/src/main.rs`, `workitems/src/main.rs`,
  `sandbox/src/main.rs`, `portal/src/main.rs`,
  `connectors/src/bin/github-connector.rs` (plus Portal's dead daemon
  config and the crates' now-unused `clap`/`signal` dependencies). Every
  former `CARGO_BIN_EXE_*` test helper now composes the real module over
  its production `bootstrap.rs` assembler in process, keeping crash/restart
  semantics over real Postgres/NATS/S3.
- **Proof:** `bash stack/up.sh && bash stack/smoke.sh` on a disposable
  project — healthy app/harness/gateway, zero standalone containers, one
  loopback port, NATS ACL matrix, composite `/healthz` + `/openapi.json` +
  `/v0/openapi/{module}`, admin/outsider denials with audit, a real DBOS
  workflow approval to `completed` and cancellation to `cancelled`, a real
  Docker sandbox create/exec/file-round-trip/destroy with zero host
  residue, the Portal HTTP surface through the gateway, and a container-log
  secret scan. No live vendor scenario was rerun in the cutover round.
- **Honest data posture:** no `aioverload-stack_*` volumes existed on the
  host, so **no live-data migration or preserved-volume cutover is
  claimed**. If preserved volumes ever exist elsewhere, the safe sequence
  is: dump each domain independently (`pg_dump`), restore into a snapshot,
  rehearse with every module `passive`, fully drain and stop legacy
  writers, then start `aioverload-app` as the single `active` owner (never
  merge schemas, run cross-domain SQL or edit applied migrations).

Remaining out of scope: the external-issue webhook leg (the GitHub App
webhook remains inactive; no vendor setting was changed) and M3–M7 work.

> **M3 update:** the single-`app` six-container layout above is the M2
> historical record. The current Compose stack runs two `app-api` and two
> `app-worker` replicas (nine permanent containers) — see
> [`stack/docs/ha.md`](../stack/docs/ha.md).
