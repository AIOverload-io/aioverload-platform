# Local stack high availability (M3 Compose HA)

This document describes the split two-API / two-worker topology of the
local Compose stack (`stack/compose.yml`), its NATS identities and ACLs,
the phased boot, and the exact failure semantics proven by
`stack/smoke-ha.sh` (ADR-0038 as revised by ADR-0039).

## 1. Topology

The same `aioverload-app` binary runs in two roles across **four**
containers, alongside the three infrastructure services, the separately
deployed harness and the gateway — **nine permanent containers**:

| Service | Role | Replica / executor id | Private port | Docker socket | Network alias |
|---|---|---|---|---|---|
| `postgres` | Per-domain Postgres 16 | — | `5432` | no | `postgres` |
| `nats` | NATS 2.12 + JetStream | — | `4222`, `8222` (monitoring) | no | `nats` |
| `seaweedfs` | S3-compatible object store | — | `8333` | no | `seaweedfs` |
| `app-api-1` | `api` only (`APP_ROLES__API=true`, `APP_ROLES__WORKER=false`) | `api-1` | `8960` (`/healthz`, `/openapi.json`, `/v0/*`, `/webhooks/github`, Portal) | **no** | `app-api` |
| `app-api-2` | `api` only | `api-2` | `8960` | **no** | `app-api` |
| `app-worker-1` | `worker` only (`APP_ROLES__API=false`, `APP_ROLES__WORKER=true`) | `worker-1` | `8961` (`/healthz` + guarded sandbox HTTP exceptions only) | **yes** | `app-worker` |
| `app-worker-2` | `worker` only | `worker-2` | `8961` | **yes** | `app-worker` |
| `harness` | Separately deployed agent runtime | — | `8910` | **no** | `harness` |
| `gateway` | Traefik OSS ingress | — | `8080` (published as `127.0.0.1:8080`), `8090` (ping) | **no** | `gateway` |

- **API replicas are stateless.** They serve guarded HTTP reads and local
  invariant writes, the composite `/healthz` + `/openapi.json` +
  `/v0/openapi/{module}` probes/docs, the GitHub webhook ingress and the
  presentation-only Portal. They **never** launch DBOS executors or
  recovery, NATS durable consumers, reconcilers, outbox relays or GC/
  retention loops, and they **never** dial Docker (verified by
  `crates/aioverload-sandbox/tests/lazy_docker.rs` and the Compose smoke).
- **Workers own all background effects and Docker.** Only `app-worker-1`
  and `app-worker-2` mount `/var/run/docker.sock` (as root, never
  `--privileged`). Each worker boots with a deterministic, distinct
  `APP_REPLICA__ID` (`worker-1`, `worker-2`) that keys both its launcher
  replica/run leases (`0011_run_owner_leases.sql`) and its DBOS executor
  leases (`0004_executor_leases.sql`). Two live processes cannot share one
  replica id.
- **Private worker HTTP face.** Each worker binds `0.0.0.0:8961`
  (`APP_WORKER_BIND`) **after** `start_workers()` completes, so a healthy
  `:8961/healthz` means migrations, Cedar sync, DBOS launch and consumers
  are all up. Its router exposes only `/healthz` and the guarded sandbox
  routes — no IAM, launcher, workflows, workitems, connector or Portal
  routes (any other path is denied `403` by the guard-first middleware:
  no action/resource contract is declared). No host port is published.
- **Configuration.** Both roles share `stack/config/app.toml`; Compose
  supplies the role flags, `APP_WORKER_BIND`, `APP_REPLICA__ID` and
  `APP_SANDBOX__WORKER_URL=http://app-worker:8961` per service.

## 2. Phased boot (no fresh-cluster races)

`stack/up.sh` boots in order so a fresh cluster never races two migration,
Cedar-policy or day-one-admin writers, and never boots an API against a
missing DBOS schema (`Engine::connect_reader` does not migrate):

1. **Secrets** — `secrets-init.sh` generates synthetic local secrets once.
2. **Images** — `docker compose --profile bootstrap build`.
3. **Infra** — `postgres`, `nats`, `seaweedfs` healthy.
4. **`app-worker-1` alone** — migrates the six domain stores and the DBOS
   system schema, syncs the composite Cedar policies, creates the day-one
   `admin`, claims `worker-1`, launches its DBOS executors and consumers,
   and binds `:8961`.
5. **`app-api-1` + identities** — `app-api-1` connects read-only to the
   DBOS schema and serves `http://app-api:8960`; the `bootstrap` one-shot
   mints/reuses the four machine principals, service tokens and the
   `artifacts` bucket.
6. **Full replica set** — `app-worker-1` and `app-api-1` are recreated
   with the minted tokens; `app-worker-2`, `app-api-2` and `harness` start.
7. **Definitions** — `story-refinement` and `story-implementation` publish
   through `http://app-api:8960`.
8. **Gateway** — Traefik starts once both API replicas are healthy.

Every phase is idempotent and resumable.

## 3. NATS identities and ACLs

`stack/nats/nats-server.conf.template` (rendered by `secrets-init.sh`)
defines eight static identities; anything unlisted is denied:

- **`app-api` (shared by `app-api-1` and `app-api-2`).**
  `secrets/env/app-api.env` is mounted **last** on both API services, so
  every hosted module's bus connection authenticates as `app-api`:
  - **Publish (exact verbs only):**
    `sandbox.v0.env.*.cmd.{create,inspect,exec,copy-in,copy-out,destroy}`,
    `launcher.v0.run.*.cmd.{create,stop}`,
    `workflows.v0.execution.*.cmd.{start,signal,cancel}`,
    `workflows.v0.approval.*.cmd.decide`, and
    `workitems.v0.item.*.cmd.import_external` (signed-webhook external
    issue import, which awaits only the JetStream `PublishAck`).
  - **Subscribe:** `_INBOX.>` (publish acks) and
    `{sandbox.v0.env.*,launcher.v0.run.*,workflows.v0.execution.*,workflows.v0.approval.*}.evt.reply`.
  - **Denied:** all `$JS.API.*` stream/consumer administration, all
    lifecycle subjects, `iam.v0.audit.>` (API guard decisions write
    `*_outbox` in the same Postgres transaction; workers relay them), all
    other workitems/harness commands, and `run.v0.completed`.
- **Worker domain identities (`iam`, `sandbox`, `launcher`, `workflows`,
  `workitems`, `github-connector`).** Used by the workers exactly as
  before, with two split-mode adjustments:
  - `launcher` may publish `sandbox.v0.env.*.cmd.>` and subscribe
    `sandbox.v0.env.*.evt.reply`, so a service-driven `LaunchDefinedAgent`
    on a worker reaches Docker directly over `SANDBOX_CMD`
    (`launcher.sandbox.transport = "nats"`) — **no `worker → api → worker`
    hop**.
  - In split mode there is no in-process `LocalFlowCommands` (that port
    requires both roles in one process). `workitems::ops` on a worker calls
    `StartClient` over the `workflows` bus, so `workflows` may publish
    `workflows.v0.execution.*.cmd.{start,cancel}` and subscribe
    `workflows.v0.execution.*.evt.reply`. `workflows` still cannot publish
    definition or approval commands, and the `workitems` identity itself
    still cannot publish execution commands.
- **`harness`.** Unchanged (its own `HARNESS_CMD` stream and session
  lifecycle subjects).

`stack/smoke/nats-acl.sh` proves every allow and deny above against the
live server.

## 4. Sandbox routing and ownership

On an API replica, `WorkerSandbox` (`crates/aioverload-sandbox/src/port.rs`)
resolves ownership from Postgres (`StoreOwners`) and routes:

- **Over `SANDBOX_CMD` (JetStream):** non-secret environment create,
  inspect/read, idempotent `exec` (`command_id` set), file copy in/out and
  destroy. The caller's bearer never crosses JetStream: `app-api` mints a
  per-call, single-subject, 60-second IAM command proof.
- **Over private worker HTTP (`http://app-worker:8961`):** the three
  documented synchronous exceptions — secret-bearing bridge manifests
  (never serialized onto JetStream), streaming NDJSON `exec`
  (`command_id` absent, used by the harness's `exec` tool), and the
  org-admin environment list. If no worker URL is configured, these fail
  closed with `503` before any side effect.

Because all workers share the host Docker daemon, either worker can exec
into, copy files for, or destroy an environment created by the other.

## 5. Gateway load balancing

`stack/gateway/dynamic/routes.yml` points every router (`app-api`) at both
`http://app-api-1:8960` and `http://app-api-2:8960`:

- **No sticky sessions** (no affinity cookie): every request carries its
  own bearer and reads shared Postgres/JetStream state.
- **Active health check** on `/healthz` every `3s` (`1s` timeout, `2s`
  when unhealthy) plus **passive health check** (`maxFailedAttempts: 1`,
  `failureWindow: 3s`) eject a killed API replica.
- **Connection-failure retry** (`attempts: 3`, `initialInterval: 100ms`)
  re-issues a request only when the chosen backend never answered (for
  example, killed just before the health check noticed). Every command
  behind these routes is idempotent by its deterministic command/run id,
  and a response that already started streaming never retries.

## 6. Accepted failure semantics

These are the semantics M3 proves — and their boundaries:

- **Worker crash during an active run (adoption, not migration).** Each
  active run carries `(owner_replica_id, fencing_epoch, lease_until)` with
  a `30s` TTL renewed every `10s`. If the owner dies, peers never touch
  the run while its lease is live. Once the lease expires, a peer's
  periodic reconciler atomically claims it (`fencing_epoch + 1`), which
  fences out every stale-owner write in SQL, destroys the environment
  **once** (`env_destroyed`), and closes the run `failed` (or `stopped` if
  it was stopping) with **exactly one** `run.v0.completed` event.
  - **Not live process migration:** an in-flight model turn or CLI process
    on the dead worker is **not** resumed on the peer. The separately
    deployed harness may finish its own session, but the platform run is
    closed `failed` by the adopting worker. Harness-session HA is a
    separate gate.
- **Worker restart.** A restarted worker reclaims its stable `replica.id`
  only after the dead incarnation's lease expires (or was released on
  clean drain), reclaims any remaining own-incarnation non-terminal runs
  in `reconcile_boot`, and retries unconfirmed environment destroys. A run
  already closed by a peer is terminal: the restarted worker changes
  nothing and emits no duplicate event.
- **DBOS workflow recovery.** Both `aioverload-workflows` and
  `aioverload-app` (`LaunchDefinedAgent`) hold `(app_name, executor_id)`
  leases in `dbos_executor_leases`. A peer's recovery sweep detects expired
  executors and calls DBOS's `reenqueue_for_recovery` for their `PENDING`
  workflows of the same `app_version`. Live executors' workflows are never
  re-enqueued underneath them, and deterministic workflow/step ids keep
  state transitions single.
- **Transactional outbox (at-least-once, never exactly-once).** Domain
  state changes and their `*_outbox` rows commit in the same per-domain
  Postgres transaction. Worker relays claim batches with
  `FOR UPDATE SKIP LOCKED` + a `15s` lease, publish to JetStream with
  `Nats-Msg-Id = event id` and await the `PublishAck` before marking
  `published_at`. A crash before the ack leaves the row for a peer; a crash
  after the ack but before the mark republishes the **same event id**,
  which JetStream deduplicates within its `15m` window (and idempotent
  consumers deduplicate beyond it). There is no app-global outbox DB and
  no exactly-once external-effect claim.
- **Single-executor scheduled ticks.** Every worker wakes on the same
  deterministic `tick_id = epoch_millis / interval_millis` bucket and races
  one atomic claim in its domain's `*_scheduled_ticks` table, heartbeating
  while the pass runs. Exactly one replica completes a tick; a completed
  tick can never be claimed again (`attempts = 1`), and an expired
  uncompleted claim can be reclaimed by a peer.
- **API crash.** APIs hold no exclusive leases. Traefik ejects the dead
  replica and serves reads, Portal, webhooks and guarded commands from the
  survivor; restarting the API rejoins the pool with no session loss.

## 7. Offline bounded drill model

`stack/smoke-ha.sh` needs a real agent turn (delegation → sandbox create →
harness session → Cedar-gated `exec` tool in Docker → streamed `run_events`
→ terminal outbox) without calling a vendor or requiring `KIMI_API_KEY`.

`crates/aioverload-harness/src/providers/mod.rs` selects
[`ScriptedProvider`] when a model catalog profile sets
`reference_prefix = "scripted"`. `stack/config/harness.toml` declares
`ha-scripted`, and `stack/config/app.toml` declares the `ha-drill` launch
profile (`tools = ["exec"]`, `toolsets = ["shell"]`). One turn:

1. calls `exec` with `sh -c "echo scripted-step-1; sleep 25; echo scripted-step-2"`
   (25 seconds of live run time, comfortably covering Docker Desktop's
   pause/exec/kill latency so the SSE head can be read on one API, a worker
   killed mid-turn, and the tail resumed on the other);
2. answers `scripted turn completed` and ends the turn `answered`.

The `kimi` profile and live Story→PR path are unchanged.

## 8. Running the proofs

```sh
export COMPOSE_PROJECT_NAME=aioverload-m3ha   # optional isolated project
bash stack/up.sh
bash stack/smoke.sh      # full deployment smoke across both APIs/workers
bash stack/smoke-ha.sh   # real kill/failover/outbox/tick/SSE/API drills
```

`smoke-ha.sh` kills real containers (`docker kill` with auto-restart
disabled during the outage so the peer must adopt), restarts them, verifies
zero Docker residue and zero duplicate terminal facts, and leaves all nine
containers healthy. Bring the stack down with `bash stack/down.sh`
(preserves volumes) or see `stack/README.md` to destroy an isolated project.

## 9. Explicit non-claims

- **No infrastructure HA:** one `postgres`, one `nats` and one `seaweedfs`
  container. Losing any of them stops the control plane.
- **No harness-session HA or live run migration** (see §6).
- **No multi-host / Kubernetes claim:** all four app containers share one
  Docker daemon on one Docker Desktop host. Kubernetes runtime and M4–M6
  features (pinned `AgentDefinition`s, MCP gateway, K8s backend) are out of
  scope.
- **Local-development security posture:** loopback-only plain HTTP by
  default, `secrets/` files for key custody, non-admin service identities.
