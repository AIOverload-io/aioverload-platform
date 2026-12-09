# aioverload-harness

The AiOverload agent runtime: sessions with the codex event taxonomy, the agent loop over rig providers, MCP tools through the rmcp client, every tool call gated by Cedar, rollout session logs on object storage — behind the platform guard, on the shared HTTP bootstrap.

The harness is one of the platform's services (ADR-0012): the launcher creates sessions here and the bridge streams them out. The service is dual-face under ADR-0013 (async-first): the guarded **HTTP session API** below, and its messaging twin, the guarded NATS command face — both sharing one operation layer, one Cedar baseline and one audit trail.

## The session API (contract-first)

Five guarded routes under `/v0`, assembled from the route annotations (utoipa), served at `/openapi.json`, and committed as the baseline `contracts/openapi.json` — CI drift-gates the committed document against the code, and the launcher is built against the same plan, so drift is the first thing anything notices:

| Route | Action | Who (committed baseline) |
|---|---|---|
| `POST /v0/sessions` | `harness.sessions.create` | any authenticated principal |
| `GET /v0/sessions/:id` | `harness.sessions.read` | the session's owner or an org-admin |
| `POST /v0/sessions/:id/messages` | `harness.sessions.message` | the session's owner or an org-admin |
| `POST /v0/sessions/:id/stop` | `harness.sessions.stop` | the session's owner or an org-admin |
| `GET /v0/sessions/:id/events` | `harness.sessions.events` | the session's owner or an org-admin |

A message turn streams back as NDJSON (`application/x-ndjson`): one session event per line, the stored history first on `events`, then the live turn's events until it exits. `UPDATE_CONTRACTS=1 cargo test` regenerates the committed contracts — the OpenAPI document, the Cedar schema and baseline, and the per-subject event schemas.

**Idempotent commands (ADOPTED — ADR-0016):** the mutating routes take an optional caller-supplied id — `session_id` on create (the get-or-create key), `command_id` on message and stop — journaled durably in the session store (`session_commands`, migration 0002): a redelivery replays the stored result verbatim (the created record, the turn's stored events, the stop's flag), different content under the same id is a `409`, a transient failure is taken over and re-run, and a crashed create/message is never silently re-run (a crashed create is adopted from the sessions table; a crashed message replays its terminal "outcome unknown" — retry under a new id). A stop is idempotent by nature, so a crashed stop is taken over and re-run. Absent the id, the routes behave exactly as before. The seam both faces call is `src/ops.rs`.

**The `who` (ADOPTED — ADR-0012):** the plan's end-state grants the session routes to the launcher and bridge holding the session's *delegated agent token*. Delegated tokens now verify through iam's introspection route — the chain checked against the fresh record per request — and evaluate on behalf of the delegator, roles always stripped; ownership resolves from this service's own store at decision time, so a session an agent creates for its delegator belongs to the delegator. The adoption is the sandbox's and launcher's landed pattern, taken as-is.

## The agent loop

One turn is a state machine (`src/agent_loop.rs`): user message → model → tool calls → gated execution → results fed back → next model call → answer. Streaming completions fold into a clean vocabulary (`ModelItem`: text, tool calls, done); every tool call is a Cedar decision before it executes (`src/permissions.rs`), deny by default, every decision audited on the bus; the turn exits with an explicit outcome (`answered`, `stopped`, `errored`) recorded as the taxonomy's `exit` event. Turns stop at the step budget (`sessions.max_turn_steps`) and the context budget (`sessions.max_context_tokens`, truncation in `src/context.rs`).

## Providers (config, never code)

Providers and models come from the committed catalog (`catalogs/models.json`) plus config entries, resolved by profile at session creation:

- `mistral` — Mistral La Plateforme (rig's mistral dialect, `MISTRAL_API_KEY`)
- `openai` — OpenAI (rig's openai dialect, `OPENAI_API_KEY`)
- `anthropic` — Anthropic (rig's anthropic dialect, `ANTHROPIC_API_KEY`)
- `openai-compatible` — any OpenAI-compatible endpoint (`base_url` required, key optional)
- `ollama` — a local Ollama server (unauthenticated by default)

All of them through one integration: rig-core 0.47.1 (ADR-0011). Adding a backend is a config entry, never a code change:

```toml
[[catalogs.models]]
id = "internal-gateway"
description = "an internal OpenAI-compatible gateway"
reference_prefix = "openai"
api_key_env = "INTERNAL_GATEWAY_KEY"
base_url = "http://gateway.internal/v1"
```

A same-id entry overrides the committed profile; the credential still comes from the entry's own environment variable.

## Tools (data, never code)

The tool registry is the committed catalog (`catalogs/tools.json`) plus config entries (merged by name) plus the declared tools of configured external MCP servers. Each entry carries its JSON Schema for the model, its execution backend, and its Cedar contract — the action and resource every call is decided against:

- `echo` — the deterministic echo (`harness.tool.echo`)
- `exec` — runs a command in the session's sandbox environment through the sandbox daemon's collected exec API, with the caller's own bearer token; the combined output and the exit code are reported honestly (`harness.tool.exec`)
- `read_file` / `write_file` — text files inside the session's sandbox environment workspace, over the daemon's file-copy API with the caller's own token; path confinement is the daemon's boundary (`harness.tool.read_file`, `harness.tool.write_file`)
- `<server>.<tool>` — any tool of a configured MCP server (rmcp 3.12.0, stdio transport), through its declared action (`harness.tool.mcp.<server>.<tool>`); a server's undeclared tools are never bridged. The server is a daemon child with a scrubbed environment: the child's environment is cleared at spawn and rebuilt from its configured `env` entries plus the daemon's `PATH` alone (a bare command like `npx` resolves through it, and a configured `PATH` overrides) — no daemon credential reaches the child, by construction. A call is bounded both ways — a stop request cancels it and `tools.mcp_timeout_secs` abandons a mute server (the in-flight request is dropped; the external server is not killed)

The sandbox tools need three things per call and refuse honestly when one is missing: `tools.sandbox_url` configured, the session bound to an environment (`env_id` at creation), and the caller's verified token — which the guard passes through the turn in memory only, never persisted or logged. At the sandbox daemon that token decides for itself, so a delegated agent's command runs as its delegator owns (ADR-0012). The tools stay catalog entries: a deployment without these three (or with a trimmed catalog, e.g. `echo` only) serves fine without any sandbox.

```toml
[tools]
sandbox_url = "http://127.0.0.1:8900"
mcp_timeout_secs = 60

[[tools.mcp_servers]]
name = "git"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-git"]
# the child's environment is the daemon's PATH plus exactly these
# entries (a configured PATH overrides the inherited one). npx/npm
# need a HOME for their cache and config — undeclared, the child has
# none (and under Windows it needs SystemRoot as well):
# env = { HOME = "/var/lib/aioverload", GIT_AUTHOR_NAME = "aioverload" }

[[tools.mcp_servers.tools]]
tool = "status"
action = "harness.tool.mcp.git.status"
roles = []
```

The tool contracts feed the same policy generator as the route contracts (`aioverload-iam`'s `policy_gen`): the committed Cedar schema and baseline in `contracts/cedar/` cover the committed half and are drift-gated in CI; the daemon regenerates at start over routes plus the full runtime catalog so config-declared tools gate too. The policy matrices live next to the policies they test (`contracts/cedar/policy_tests.json`), evaluated through real Cedar — ADR-0011's inline policy tests.

## Session events and the rollout log

Every turn publishes the codex taxonomy (ADR-0011) on the NATS bus with versioned subjects — `harness.v0.session.started|message|agent_message|tool_call|tool_result|error|exit` — plus the platform lifecycle `session.v0.started`, and persists every event in the session store (Postgres, SQL-first: `migrations/`, `queries/*.sql`, the offline cache committed under `.sqlx/`). The **rollout session log** appends the same history to the S3-compatible object store, one JSON object per event under `sessions/<id>/rollout/` (codex-style, resumable, never rewritten); `sessions.ephemeral = true` turns it off per ADR-0011's option. Schemas per subject are committed under `contracts/schemas/`.

**Per-session event quotas (ADR-0027 §6).** The append rides the session row's counters, so a runaway turn can never grow the event stream without bound: the sequence is assigned atomically inside the insert and the counters bump in the same statement, making the quota check atomic across replicas. The terminal kinds `error`/`exit` are exempt from the count/byte refusal — the session must always record its own ending — but still bump the counters; every kind stays payload-capped, the cap checked in code before the statement. A duplicate-sequence race (a concurrent append committing between the statement's snapshot and its insert) is retried on a fresh snapshot, bounded, with the unique constraint as the backstop — never a double-numbering. A refusal is explicit and never a silent drop: the turn aborts through the recorded `error`/`exit` pair and ends `errored`, and a session whose quota is already spent refuses the opening user message before the first model round-trip.

## The NATS command face

The messaging twin of the session routes (ADR-0013, ADR-0016): guarded, idempotent commands on resource-scoped subjects — `harness.v0.session.<id>.cmd.{create,message,stop}` — served as a JetStream durable pull consumer on the `HARNESS_CMD` WorkQueue stream (every instance shares the one durable; two pull loops run concurrently so a long turn never starves the stop that ends it). The contracts (`contracts/commands.json`, drift-gated) repeat the HTTP vocabulary — same actions, same `HarnessSession` kind, same `who` (owner or org-admin; the org-admin arm is inert on this face because proofs carry no roles) — so the one Cedar baseline governs both faces. Publisher identity is proven, never asserted: every command carries iam's `x-aioverload-publisher-proof` bound to the exact subject and payload hash; delegated agents evaluate on behalf of their delegator with roles stripped. Idempotence is the R4A journal's, unchanged — the guard's store port is an envelope-level view of the same `session_commands` table, so a redelivered envelope replays its recorded reply verbatim (a replayed `message` re-streams the turn's stored events, never a second turn). Replies travel on `harness.v0.session.<id>.evt.reply`, correlated by the envelope's `correlation_id`; lifecycle events (`session.v0.started`, the taxonomy) fire on real effects only.

## The guard

The consumer-side guard mirrors the platform pattern (ADR-0003, sandbox's accepted round; ADR-0012, the launcher/sandbox adoption): every route passes the iam guard — public-key-only token verification, fresh principals read from the iam API with the caller's own token, Cedar over the committed baseline, audit on the bus, fail-closed. Delegated agent tokens verify through iam's introspection route (`GET /v0/delegations/{id}`, chain checked against the fresh record per request) and evaluate on behalf of the delegator — roles always stripped, no admin escalation through a chain. The per-session routes are owner-or-org-admin: `HarnessSession` ownership resolves from this service's own store at decision time, so a session an agent creates for its delegator belongs to the delegator. Undeclared routes deny; an unauditable allow is withdrawn.

## Configuration

Layered the shared way (serde defaults <- `--config` `.toml`/`.json` <- `HARNESS_*` env vars <- `--set`), key knobs:

```toml
[http]
bind = "127.0.0.1:8910"
[db]
url = "postgres://..."
[events]
nats_url = "nats://..."
# optional static bus identity (never both, never half a pair):
# nats_user = "harness" / nats_password = "..." or nats_credentials_file = "..."
[guard]
iam_url = "http://127.0.0.1:8900"
token_public_key = "..."
[s3]                     # the rollout log backend; sessions.ephemeral disables it
bucket = "aioverload-harness"
[sessions]
max_turn_steps = 32
max_context_tokens = 32000
ephemeral = false
[events_quota]           # ADR-0027 §6: the append rides the session row's counters; a refusal aborts the turn explicitly
max_events_per_stream = 50000
max_event_payload_bytes = 262144
max_stream_bytes = 268435456
[tools]
sandbox_transport = "nats"            # "http" (needs sandbox_url) or "none" (tools refuse honestly)
sandbox_timeout_secs = 120
mcp_timeout_secs = 60
```

## Tests

Unit tests cover the loop's state machine, the tool-gating matrices (including every deny path), the event taxonomy shapes and catalog parsing; integration tests drive the real stack with real containers (through bollard) — Postgres and NATS, the guard proven end-to-end in process over a real HTTP socket with the real iam (allows, denials, the delegated-chain matrix, audit on iam's own trail), the sandbox tools against a stub daemon speaking exactly the sandbox contract, and the MCP host over the real child-process stdio transport. No model API is ever called in CI: the provider layer sits behind a trait with a scripted provider for tests — real-provider behavior is config-time, not test-time.

## License

Apache-2.0.
