# aioverload-harness

The AiOverload agent runtime: sessions with the codex event taxonomy, the agent loop over rig providers, MCP tools through the rmcp client, every tool call gated by Cedar, rollout session logs on object storage — behind the platform guard, on the shared HTTP bootstrap.

The harness is one of the platform's services (ADR-0012): the launcher creates sessions here and the bridge streams them out. This round serves the **HTTP session API** — one of the service's two faces under ADR-0013 (dual-face, async-first); a NATS messaging face for session traffic is a planned follow-up round once the events lib grows its command-guard plumbing, so the HTTP API is not the only or permanent interface between services.

## The session API (contract-first)

Five guarded routes under `/v0`, assembled from the route annotations (utoipa), served at `/openapi.json`, and committed as the baseline `contracts/openapi.json` — CI drift-gates the committed document against the code, and the launcher is built against the same plan, so drift is the first thing anything notices:

| Route | Action | Who (committed baseline) |
|---|---|---|
| `POST /v0/sessions` | `harness.sessions.create` | any authenticated principal |
| `GET /v0/sessions/:id` | `harness.sessions.read` | org-admin (interim — see below) |
| `POST /v0/sessions/:id/messages` | `harness.sessions.message` | org-admin (interim — see below) |
| `POST /v0/sessions/:id/stop` | `harness.sessions.stop` | org-admin (interim — see below) |
| `GET /v0/sessions/:id/events` | `harness.sessions.events` | org-admin (interim — see below) |

A message turn streams back as NDJSON (`application/x-ndjson`): one session event per line, the stored history first on `events`, then the live turn's events until it exits. `UPDATE_CONTRACTS=1 cargo test` regenerates the committed contracts — the OpenAPI document, the Cedar schema and baseline, and the per-subject event schemas.

**The interim on `who`:** the plan's end-state grants session routes to the launcher and bridge holding the session's *delegated agent token*. Delegated tokens are denied fail-closed everywhere in this round — a sandbox adoption round in flight is adjudicating the chain-verification pattern, and this repo deliberately does not invent its own (ADR-0011: adopt the proven pattern in a fast-follow). Until then the committed baseline grants the routes to org-admin, mirroring the sandbox's accepted posture, and the routes themselves are the committed contract the fast-follow re-whos.

## The agent loop

One turn is a state machine (`src/agent_loop.rs`): user message → model → tool calls → gated execution → results fed back → next model call → answer. Streaming completions fold into a clean vocabulary (`ModelItem`: text, tool calls, done); every tool call is a Cedar decision before it executes (`src/permissions.rs`), deny by default, every decision audited on the bus; the turn exits with an explicit outcome (`answered`, `stopped`, `errored`) recorded as the taxonomy's `exit` event. Turns stop at the step budget (`sessions.max_turn_steps`) and the context budget (`sessions.max_context_tokens`, truncation in `src/context.rs`).

## Providers (config, never code)

Providers and models come from the committed catalog (`catalogs/models.json`) plus config entries, resolved by profile at session creation:

- `mistral` — Mistral La Plateforme (rig's mistral dialect, `MISTRAL_API_KEY`)
- `openai` — OpenAI (rig's openai dialect, `OPENAI_API_KEY`)
- `anthropic` — Anthropic (rig's anthropic dialect, `ANTHROPIC_API_KEY`)
- `openai-compatible` — any OpenAI-compatible endpoint (`base_url` required, key optional)
- `ollama` — a local Ollama server (unauthenticated by default)

All of them through one integration: rig-core 0.47.1 (ADR-0011). Adding a backend is a config entry, never a code change.

## Tools (data, never code)

The tool registry is the committed catalog (`catalogs/tools.json`) plus config entries (merged by name) plus the declared tools of configured external MCP servers. Each entry carries its JSON Schema for the model, its execution backend, and its Cedar contract — the action and resource every call is decided against:

- `echo` — the deterministic echo (`harness.tool.echo`)
- `exec` — runs a command in the harness's own environment, wall-clock timeout, exit code reported honestly (`harness.tool.exec`)
- `read_file` / `write_file` — text files inside the session workspace root, confinement enforced (`harness.tool.read_file`, `harness.tool.write_file`)
- `<server>.<tool>` — any tool of a configured MCP server (rmcp 3.12.0, stdio transport), through its declared action (`harness.tool.mcp.<server>.<tool>`); a server's undeclared tools are never bridged

```toml
[[tools.mcp_servers]]
name = "git"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-git"]

[[tools.mcp_servers.tools]]
tool = "status"
action = "harness.tool.mcp.git.status"
roles = []
```

The tool contracts feed the same policy generator as the route contracts (`aioverload-iam`'s `policy_gen`): the committed Cedar schema and baseline in `contracts/cedar/` cover the committed half and are drift-gated in CI; the daemon regenerates at start over routes plus the full runtime catalog so config-declared tools gate too. The policy matrices live next to the policies they test (`contracts/cedar/policy_tests.json`), evaluated through real Cedar — ADR-0011's inline policy tests.

**The fast-follow:** `exec`/`read_file`/`write_file` run in the harness's own environment this round; delegating them into a sandbox environment's exec/file API is the adoption round after the sandbox pattern is adjudicated.

## Session events and the rollout log

Every turn publishes the codex taxonomy (ADR-0011) on the NATS bus with versioned subjects — `harness.v0.session.started|message|agent_message|tool_call|tool_result|error|exit` — plus the platform lifecycle `session.v0.started`, and persists every event in the session store (Postgres, SQL-first: `migrations/`, `queries/*.sql`, the offline cache committed under `.sqlx/`). The **rollout session log** appends the same history to the S3-compatible object store, one JSON object per event under `sessions/<id>/rollout/` (codex-style, resumable, never rewritten); `sessions.ephemeral = true` turns it off per ADR-0011's option. Schemas per subject are committed under `contracts/schemas/`.

## The guard

The consumer-side guard mirrors the platform pattern (ADR-0003, sandbox's accepted round): every route passes the iam guard — public-key-only token verification, fresh principals read from the iam API with the caller's own token, Cedar over the committed baseline, audit on the bus, fail-closed. Undeclared routes deny; an unauditable allow is withdrawn.

## Configuration

Layered the shared way (struct defaults <- `--config` `.toml`/`.json` <- `HARNESS_*` env vars <- `--set`), key knobs:

```toml
[http]
bind = "127.0.0.1:8910"
[db]
url = "postgres://..."
[events]
nats_url = "nats://..."
[guard]
iam_url = "http://127.0.0.1:8900"
token_public_key = "..."
[s3]                     # the rollout log backend; sessions.ephemeral disables it
bucket = "aioverload-harness"
[sessions]
max_turn_steps = 32
max_context_tokens = 32000
ephemeral = false
[tools]
workspace_root = "/var/lib/aioverload-harness/workspaces"
exec_timeout_secs = 60
```

## Tests

Unit tests cover the loop's state machine, the tool-gating matrices (including every deny path), the event taxonomy shapes and catalog parsing; integration tests drive the real stack through testcontainers — Postgres and NATS, the guard proven end-to-end in process over a real HTTP socket (allows, denials, the delegated-token fail-closed, audit on the bus), and the MCP host over the real child-process stdio transport. No model API is ever called in CI: the provider layer sits behind a trait with a scripted provider for tests — real-provider behavior is config-time, not test-time.

## License

Apache-2.0.
