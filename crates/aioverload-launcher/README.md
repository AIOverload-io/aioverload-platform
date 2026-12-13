# aioverload-launcher

Agent launches for the AiOverload platform: one guarded API that turns a prompt into a running harness — a delegated agent in a sandboxed environment, its output streamed and recorded, its artifacts kept, its lifecycle on the event bus.

The launcher owns the run: the pipeline (authorize → delegate → provision → spawn → stream → finalize) is the state machine, Postgres is its durable record, and every harness it can run is an entry in a committed catalog — data, never code branches (ADR-0005).

## The catalog is the registry

Every harness arrives as an entry in [`catalog/harnesses.toml`](catalog/harnesses.toml) — id, kind, command, args, env, protocol — parsed at startup and served by `GET /v0/harnesses`. Dispatch is dynamic, keyed by `kind`:

- **`ours`** — the platform's own harness, driven through its session API (`POST /v0/sessions`, then the streaming message turn).
- **`acp`** — the universal adapter: every ACP-speaking CLI (vibe, kimi, opencode — `agent-client-protocol` 5.6.1) runs through one code path with zero custom code.
- **`claude-cli`, `codex-cli`, `pi-rpc`** — the curated adapters, one per output protocol the research round pinned: `claude -p --bare --output-format stream-json`, `codex exec --json`, `pi --mode rpc`.

Adding a harness is a catalog entry, not a release. Adding an output *protocol* is an adapter; adding a CLI that speaks ACP is neither — it's a line of TOML.

## One launch, end to end

`POST /v0/agents` runs the pipeline:

1. **authorize** — the guard has already decided: every route declares its action/resource contract, Cedar evaluates it against the live principal data, every decision lands on the audit bus;
2. **delegate** — iam mints a delegation and an agent token carrying a *strictly smaller* subset of the caller's scopes;
3. **provision** — the sandbox creates the environment (the caller owns it); the launcher copies the runner script and the payloads in, and runs the profile's setup commands. No credential material ever rides into the environment (ADR-0021 §2 — the agent reads nothing it could publish with);
4. **spawn** — ours through its session API, external harnesses through the adapter's exec plan inside the environment;
5. **stream** — the harness's output parses into the platform's run-event taxonomy (ADR-0011), recorded durably, broadcast live on the SSE output route, published as `agent.launched` on the bus;
6. **finalize** — the exit closes the run, uploads the event and output logs to the object store (ADR-0008), destroys the environment, and emits the lifecycle event.

Every transition is a row in Postgres, and every transition is guarded in the SQL itself, so first-writer-wins holds across replicas: a non-terminal transition never lands on a closed run, no event records after the close, and exactly one terminal transition ever happens. Each non-terminal run carries an owner lease (`0011_run_owner_leases.sql`: `owner_replica_id`, `fencing_epoch`, `lease_until`), renewed by its owner's heartbeat; only the current epoch may write, finalize or confirm a destroy. The boot and periodic reconcilers atomically claim only runs whose owner lease expired (plus, at boot, a dead predecessor of this same `replica.id` once this process holds the exclusive `launcher_replicas` claim) — never another live replica's active runs — bumping the epoch to fence out stale writers, then sweep terminal runs whose environment destroy never confirmed, so a failed destroy leaks nothing and a confirmed one is never destroyed twice.

## Agent deployments

`POST /v0/agents` with a `deployment` spec composes an **AgentDeployment** (ADR-0017, ADR-0019) instead of a plain run: one deployed agent — a harness profile, a sandbox manifest with its **bridge sidecar**, and a per-deployment identity — ridden by the same create/stop faces, no new surface. The bridge image comes from the launcher configuration (`deployment.bridge_image`), never from the request: the bridge holds the deployment credential, so it is platform-pinned infrastructure.

Two shapes:

- **D1 — external agent.** The agent runs in the environment and dials the bridge (the `bridge` alias on the environment network) speaking the wire protocol (`contracts/wire.json` in the bridge repo). The bridge holds no iam credential, so no key is provisioned. The agent learns its deployment id at startup from its primary toolset's environment: the composition injects `DEPLOYMENT_ID` — the platform-generated id, non-secret metadata — into the manifest's `toolset_env`, so the caller never chooses it and no credential rides along.
- **D2 — own harness.** The caller first creates the `X→D` delegation herself (iam's delegation route is self-resource), then composes with its `delegation_id` — the agent identity derives from the delegation inside iam, never from the request (ADR-0021 §3). iam's provision route creates the agent's API key itself (**no org-admin call happens anywhere**); the launcher exchanges it naming the delegation (the chained exchange → `on_behalf_of = X`), creates the harness session with that credential — so the harness records the **owner**, which is what lets the bridge's relayed commands pass the session's owner check — and injects the session id, the delegation id and `D`'s key into the bridge spec. **The bridge alone holds the credential**: no toolset container, no agent process ever sees it.

Both shapes provision one **account-signed NATS user credential** per deployment through iam's `POST /v0/deployment-credentials` (ADR-0021): the JWT, its stable seed and its expiry are injected into the bridge spec, the bridge renews the JWT at half-life by possession proof, and the stop revokes it. The static scoped pair of the local slice is retired.

Two invariants hold unconditionally: the deployment record stores **no secret material** (re-composition re-provisions a fresh credential), and a secret-bearing environment — one whose manifest carries a bridge spec — is created **exclusively through the sandbox HTTP face**, never the NATS command face, so no credential ever enters JetStream.

The bridge's coordinates (`bridge.v0.deployment.<id>.cmd.{message,stop}`, replies on `evt.reply`, the turn's output on `evt.output`) are guarded like every command face: proofs, chains, Cedar, audit — and the owner gate resolves from the bridge's own immutable config, never from a payload. A stop first relays `stop` through the bridge with a bounded wait (the agent or the harness session winds down), then revokes the deployment credential in iam (the transport push included — ADR-0021 §7), then the forced R0 cleanup destroys the environment **independently of the bridge and of the revoke's outcome** — a dead bridge never blocks a teardown.

The deployment-facing coordinates a bridge dials usually differ from the launcher's own (the bridge runs inside the deployment's network namespace): `deployment.nats_url` and `deployment.iam_url` override what the bridge spec injects, defaulting to `events.nats_url` and `iam.url`.

## Idempotent commands

`run.create` and `run.stop` are durable commands (ADR-0016), journaled in `run_commands` whatever the face — HTTP today, the NATS command face next. The first writer wins the claim atomically; a redelivery replays the stored result; a crashed executor is reconciled against the run row, never silently re-run when re-running could double the effect.

- **Create** takes an optional caller `run_id`: the same id with the same owner, harness, profile and prompt replays the run (`200`, no second delegation, environment or session); different content is a `409`. A creation in flight on another instance reports `409` and the retry replays. A crashed create is adopted when its run reached a terminal state, failed honestly when the pipeline died mid-launch (the boot reconciler closes the dangling run), retried when nothing persisted.
- **Stop** takes an optional `?command_id=`: a redelivery replays the stored record — one graceful session stop, one destroy. Without one the stop stays idempotent by run id (the R0 claim). A crashed stop re-executes safely: the claim, the graceful stop and the destroy are all guarded.

The journal is the seam both faces call: `Launcher::launch`/`Launcher::stop` return `OpOutcome` (executed vs replayed, so no duplicate lifecycle events) and `CommandError` (not-found/conflict/in-progress/failed, mapped to status codes on HTTP and to command replies on NATS).

## The NATS command face

The launcher serves `run.create` and `run.stop` as guarded NATS commands (ADR-0013, ADR-0016) on resource-scoped subjects — `launcher.v0.run.<run_id>.cmd.{create,stop}` — over a JetStream WorkQueue durable every instance shares. The composition is the HTTP guard's own discipline on the bus: proofs verify against iam's public key, delegation chains introspect over iam's API, Cedar decides on the same committed baseline, decisions audit on the platform's single trail, and the run's owner resolves fresh from the run store. The contracts are committed as data ([`contracts/commands.json`](contracts/commands.json)); the reply of every processed command is consultable on `launcher.v0.run.<run_id>.evt.reply`, correlated by the command id.

- **Create** binds the subject's run id (the client sets it as the envelope id, so the envelope-level and run-level idempotence coincide): a redelivery replays the recorded reply — one run, one environment, one session. **Stop** takes a free command id: a redelivery replays the stored record — one graceful stop, one destroy.
- **The publisher's credential never crosses the bus.** A command carries a proof, not the publisher's platform token, and the guard never hands it to the handler — so the pipeline's delegation mint and sandbox leg run with **the launcher's own service credential** (`sandbox.service_token`, no new secret), while the **run belongs to the verified publisher**. End-user attribution rides the run's owner and the command's correlation id (ADR-0016's model). The consequence, documented: a NATS-launched run's environment and harness session belong to the launcher service, so the publisher drives the run through the launcher (events, artifacts) rather than touching the environment or session directly — unlike the HTTP face, where the caller's own token owns them.
- **Teardown authority, honestly.** The sandbox's command face never honors the org-admin role — proofs carry no roles, so its org-admin arm is inert; only the environment's *owner* can destroy over NATS. The launcher therefore splits the teardown by ownership: a **service-driven launch** (the NATS face) owns its environment with the service principal, so the destroy rides the NATS face with the service's own proof — no org-admin, the authority reduction. A **caller-driven launch** (the HTTP face) owns its environment with the caller, which the launcher cannot prove post-launch without a new persistent secret — so the destroy stays on the HTTP leg with the org-admin bearer, the documented blockage (the token no longer travels for service-driven teardowns, only as sixty-second single-subject proofs where it does).

The launcher→sandbox leg follows the launch face: a service-driven launch rides the sandbox's durable command face (`sandbox.transport = "nats"`, the default) — create, copy-in, setup exec and destroy are commands proven by the service, the environment's owner. A caller-driven launch keeps the HTTP leg (the documented alternative), because the caller owns the environment and the command face could not tear it down. The external-harness spawn stays HTTP regardless (a long-lived NDJSON stream, not a command).

The launcher→harness leg rides the harness's durable command face by default too (`harness_api.transport = "nats"`): session create, the prompt-carrying `message` and the stop are commands on `harness.v0.session.<id>.cmd.*`, the proof minted from the agent's delegated token — no durable bearer crosses the bus, and a command proof is never reused as an API bearer. **The honest limitation, named:** on the messaging face the harness's turn carries no caller bearer, so its sandbox tools (exec/files) refuse with their no-credential error until the per-deployment credential lands — the integrated test asserts exactly that, and the full tool proof stays exercisable over the documented HTTP leg. The graceful session stop over NATS only reaches service-owned sessions (the org-admin role is inert on the command face); a caller-owned session honestly falls back to the environment destroy.

## Reliable lifecycle events and scheduled ticks

`agent.v0.launched` (in `Store::mark_spawned`) and `run.v0.completed` (in `Store::finish`) commit to `launcher_outbox` in the **same Postgres transaction** as the run state transition (`0012_outbox_and_ticks.sql`; M4's `run_agent_definition` follows as `0013`), with deterministic UUIDv5 event ids derived from the run id. Guard audit decisions (`OutboxAuditSink`) and command replies (`publish_recorded` after the journal write) follow the same discipline: nothing is published before its state or journal row commits. The worker's `OutboxRelay` claims unpublished rows (`FOR UPDATE SKIP LOCKED` + lease), publishes to the `LAUNCHER_EVENTS` (`agent.v0.>`, `run.v0.>`) and `IAM_AUDIT` JetStream streams with `Nats-Msg-Id = event_id` and an awaited `PublishAck`, then marks the row published. Delivery is **at-least-once** (JetStream deduplicates within its 15-minute window; consumers stay idempotent).

Reconcilers and retention sweeps (`launcher.reconcile`, `launcher.retention.artifacts`, `launcher.retention.run_events`) run as single-executor-per-tick jobs on `launcher_scheduled_ticks`: every worker wakes on the same interval bucket, one replica claims the tick, heartbeats its lease while the pass runs, and completes or releases it — so a slow sweep never races a peer, a failed pass retries immediately, and a crashed owner's pass is reclaimed after lease expiry.

## Stopping a run

`POST /v0/agents/{id}/stop` claims the run through the non-terminal `stopping` state: for `ours`, the launcher first calls the harness's own stop surface (`POST /v0/sessions/{id}/stop`, with the launcher's service token) and gives the cancelled turn a bounded grace to wind down — its wind-down events still record. Then the run closes as `stopped` and the environment is destroyed. An absent session, a missing service token or a failed stop call never block the destroy — each is named in the log. A stop that loses the claim (the run already terminal, or another stop driving) only reads the record back, and a monitor whose finalize races the stop is refused by the SQL guard: the environment dies exactly once, `run.v0.completed` publishes exactly once.

## The guard

The launcher is a consumer of iam's guard composition, mirroring `aioverload-sandbox/src/guard.rs`: iam's public-key-only `TokenVerifier`, per-request principal reads with the caller's own token, delegation chains verified through iam's introspection route, Cedar over the baseline generated from *this service's* contracts by `policy_gen`, every decision audited, fail closed on every failure (ADR-0012).

Run reads, output, and stop are owner-gated: the `LauncherRun` resource resolves its owner from the launcher's own store at decision time — the first consumer-side adoption of the attribute-resolver pattern.

## The API

| Route | Action | Contract |
|---|---|---|
| `POST /v0/agents` | `launcher.agents.create` | roles `[]` — any signed-in principal |
| `GET /v0/agents/{id}` | `launcher.agents.read` | owner or `org-admin` |
| `GET /v0/agents/{id}/output` | `launcher.agents.output` (SSE) | owner or `org-admin` |
| `GET /v0/agents/{id}/artifacts/{artifact_id}` | `launcher.agents.read` (artifact bytes) | owner or `org-admin` |
| `POST /v0/agents/{id}/stop` | `launcher.agents.stop` | owner or `org-admin` |
| `GET /v0/harnesses` | `launcher.harnesses.list` | any signed-in principal |

The artifact read (ADR-0027) shares `read_run`'s contract byte for byte, so one Cedar decision covers the run record and its bytes. The body streams from the object store — constant memory, no presigned URL, no credential ever leaving the platform; a single `Range: bytes=…` is honored with a streamed `206` (an end past EOF clamps per RFC 7233, a start at or past the size is a `416`, a malformed or multi-range header serves the full `200`). An artifact of another run is a uniform `404`; a retention-tombstoned one is a `410` until its row is hard-deleted. Every new upload records its lifecycle metadata — SHA-256 over the uploaded bytes, content type, schema version, retention class — additively on the run DTO; rows written before migration `0008` keep NULL metadata and read as `application/octet-stream`.

The OpenAPI document is assembled in process (`openapi::api_doc_json()`), served publicly by `aioverload-app` at `/openapi.json` and `/v0/openapi/launcher`, and committed as the drift-gated baseline ([`contracts/openapi.json`](contracts/openapi.json)); the Cedar schema and baseline policies generated from the same contracts live under [`contracts/cedar/`](contracts/cedar). `UPDATE_CONTRACTS=1 cargo test` regenerates both; the drift tests fail when either side changes without the other.

## Configuration

[`config.example.toml`](config.example.toml) documents the whole surface: the API bind, the Postgres store (SQL-first: the queries live in [`queries/`](queries) with the offline cache committed under `.sqlx/`, the migrations in [`migrations/`](migrations) — immutable once committed), the NATS bus, the iam/sandbox/harness-api URLs, the catalog and the launch profiles, the object store for artifacts, the run-event quotas, the retention policies, and the platform token public key the guard verifies with. Every field also arrives from the environment with the `LAUNCHER_` prefix; secrets never live in committed files.

## Run-event quotas (ADR-0027 §6)

The run's streamed events are bounded per run, whatever a harness emits:
the append rides the run row's counters (`[events_quota]` —
`max_events_per_stream` default 50,000 events, `max_event_payload_bytes`
default 256 KiB per event, `max_stream_bytes` default 256 MiB of payload
per run; an entirely absent section is the shipped defaults, and a
non-positive limit is refused at config time). A refusal is explicit and
terminal — the stream aborts and the run fails naming the limit — never a
silent drop: an event over the per-payload cap is refused in code before
the statement, and a refused append is classified by one diagnostic read
(a terminal run refuses too — a closed run records no more content). The
retention purge below never selects the counters: they stay historical.

## Retention (ADR-0027 §4/§6)

Retention is destructive, so it is **disabled by default**: with the default config no row and no object is ever deleted, nothing spawns, and the first sweep runs only after one full interval — a boot never destroys data. Two opt-in loops, each electing a single executor per tick across worker replicas (`launcher_scheduled_ticks`), bounded (`batch_size` per pass) and honest about its crash windows:

- **`[retention]`** — the artifact sweep: per class (`run-output`, `run-events`, `change-set`), tombstone the expired artifacts of **terminal runs only** (reads answer 410 from that instant), delete their objects idempotently (a crash between the steps is healed by the next pass re-deleting the same keys), then hard-delete the rows past the tombstone grace (the id becomes a 404). The orphan pass reaps row-less objects under the service's own run prefix only when they are older than `orphan_grace_hours` — an in-flight upload is always younger, and objects outside the prefix are never listed. New uploads compute `expires_at` from the class durations (a duration of `0` keeps the class forever; legacy NULL rows are never selected). **The operator invariant: a class duration must exceed the longest consumer workflow's deadline** — the longest committed definition runs 5400 s, the shipped durations start at 90 days.
- **`[events_retention]`** — the run-event row purge: bounded deletes of `run_events` rows whose run is terminal and past `terminal_after_days`. The runs rows, the artifacts and the command journals (the idempotence authority) are never selected, and the per-run counters stay historical. The ADR's honesty caveat applies verbatim: the event-log artifact is a best-effort archive, so enabling the purge accepts that the rows may be the only complete copy.

Sweeps log classes, counts and object keys — never payload bytes, never credentials — and count into `retention_deleted_total{class}`, `retention_errors_total{class}` and `retention_orphans_deleted_total`. JetStream stream retention is broker configuration, not code.

## Integration surfaces (honest)

- The **guard suite** stubs the two service legs at the HTTP boundary: a stub sandbox serves the manifest/exec/files routes with real local execution instead of containers, and a stub harness serves the session API's contract. The client boundaries are the real `SandboxClient` and the real session-API client. **`tests/stop.rs` drives the same stubs' race knobs** — held creates, held turns, failing destroys — to prove the stop paths deterministically: stop during launch, the session stop before the destroy, the finalize/stop race (zero environment left), the post-terminal write refusals, and the reconciler's destroy sweep. **`tests/commands.rs` proves the NATS command face** against the real bus and iam: idempotent create/stop, two instances on the durable, crash/restart replay, the owner/foreign/delegated authorization matrix, the fail-closed store/audit proofs, and the launcher→sandbox leg over NATS on the real engine.
- **`tests/integrated.rs` runs the whole platform for real**: the real sandbox module composed in process over the container engine (real environments, real exec, real file copies), the real harness behind its guard with its rig provider streaming against a local fake OpenAI-compatible SSE endpoint — no external model is ever called — plus real iam, real NATS audit and lifecycle events, and the run/rollout artifacts on in-memory/local object stores. Wire S3/SeaweedFS and bucket ACLs stay untested there: the `ObjectStore` trait is the same seam the backend configuration plugs into, but the configuration itself is not exercised.
- The ACP adapter is a **one-shot pipe**: it drives initialize → session/new → session/prompt over stdio and replays the transcript, but cannot answer the agent's reverse requests (client-side fs, elicitation) — the documented limitation of spawning a long-lived agent through a single exec.
- The `pi --mode rpc` envelope (JSONL) is the researched assumption; if pi's rpc differs, the adapter is the single place to change.

## Gates

CI mirrors the siblings: `fmt`, `clippy --all-targets -D warnings`, the sqlx offline-cache check against a live Postgres, `test` (unit + integration booting real Postgres and NATS via bollard containers and the real iam API in-process, plus the doc gate), and `cargo audit` with the org's accepted advisory. Locally: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps && cargo sqlx prepare --check && cargo audit --ignore RUSTSEC-2026-0620`.

The `adapters` integration tests are Unix-only — they execute real `sh` fakes on the host (`tests/adapters.rs` is `cfg(unix)`, zero tests on Windows; run them in WSL or CI). Every other suite, including the guard integration test, runs natively on Windows and Unix.

## License

Apache-2.0.
