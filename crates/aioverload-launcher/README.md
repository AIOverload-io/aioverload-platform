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
2. **delegate** — iam mints a delegation and an agent token carrying a *strictly smaller* subset of the caller's scopes, plus the agent's scoped NATS credentials;
3. **provision** — the sandbox creates the environment (the caller owns it); the launcher copies the runner script, the payloads, and the credentials in, and runs the profile's setup commands;
4. **spawn** — ours through its session API, external harnesses through the adapter's exec plan inside the environment;
5. **stream** — the harness's output parses into the platform's run-event taxonomy (ADR-0011), recorded durably, broadcast live on the SSE output route, published as `agent.launched` on the bus;
6. **finalize** — the exit closes the run, uploads the event and output logs to the object store (ADR-0008), destroys the environment, and emits the lifecycle event.

Every transition is a row in Postgres, and every transition is guarded in the SQL itself, so first-writer-wins holds across replicas: a non-terminal transition never lands on a closed run, no event records after the close, and exactly one terminal transition ever happens. A crashed launcher resumes from the store, and its boot reconciler closes what a previous process left dangling — then sweeps the terminal runs whose environment destroy never confirmed, so a failed destroy leaks nothing and a confirmed one is never destroyed twice.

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
| `POST /v0/agents/{id}/stop` | `launcher.agents.stop` | owner or `org-admin` |
| `GET /v0/harnesses` | `launcher.harnesses.list` | any signed-in principal |

The OpenAPI document is served at `GET /openapi.json` and committed as the drift-gated baseline ([`contracts/openapi.json`](contracts/openapi.json)); the Cedar schema and baseline policies generated from the same contracts live under [`contracts/cedar/`](contracts/cedar). `UPDATE_CONTRACTS=1 cargo test` regenerates both; the drift tests fail when either side changes without the other.

## Configuration

[`config.example.toml`](config.example.toml) documents the whole surface: the API bind, the Postgres store (SQL-first: the queries live in [`queries/`](queries) with the offline cache committed under `.sqlx/`, the migrations in [`migrations/`](migrations) — immutable once committed), the NATS bus, the iam/sandbox/harness-api URLs, the catalog and the launch profiles, the object store for artifacts, and the platform token public key the guard verifies with. Every field also arrives from the environment with the `LAUNCHER_` prefix; secrets never live in committed files.

## Integration surfaces (honest)

- The **guard suite** stubs the two service legs at the HTTP boundary: a stub sandbox serves the manifest/exec/files routes with real local execution instead of containers, and a stub harness serves the session API's contract. The client boundaries are the real `SandboxClient` and the real session-API client. **`tests/stop.rs` drives the same stubs' race knobs** — held creates, held turns, failing destroys — to prove the stop paths deterministically: stop during launch, the session stop before the destroy, the finalize/stop race (zero environment left), the post-terminal write refusals, and the reconciler's destroy sweep.
- **`tests/integrated.rs` runs the whole platform for real**: the real sandbox daemon over the container engine (real environments, real exec, real file copies), the real harness daemon behind its guard with its rig provider streaming against a local fake OpenAI-compatible SSE endpoint — no external model is ever called — plus real iam, real NATS audit and lifecycle events, and the run/rollout artifacts on in-memory/local object stores. Wire S3/SeaweedFS and bucket ACLs stay untested there: the `ObjectStore` trait is the same seam the backend configuration plugs into, but the configuration itself is not exercised.
- The ACP adapter is a **one-shot pipe**: it drives initialize → session/new → session/prompt over stdio and replays the transcript, but cannot answer the agent's reverse requests (client-side fs, elicitation) — the documented limitation of spawning a long-lived agent through a single exec.
- The `pi --mode rpc` envelope (JSONL) is the researched assumption; if pi's rpc differs, the adapter is the single place to change.

## Gates

CI mirrors the siblings: `fmt`, `clippy --all-targets -D warnings`, the sqlx offline-cache check against a live Postgres, `test` (unit + integration booting real Postgres and NATS via bollard containers and the real iam API in-process, plus the doc gate), and `cargo audit` with the org's accepted advisory. Locally: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps && cargo sqlx prepare --check && cargo audit --ignore RUSTSEC-2026-0620`.

The `adapters` integration tests are Unix-only — they execute real `sh` fakes on the host (`tests/adapters.rs` is `cfg(unix)`, zero tests on Windows; run them in WSL or CI). Every other suite, including the guard integration test, runs natively on Windows and Unix.

## License

Apache-2.0.
