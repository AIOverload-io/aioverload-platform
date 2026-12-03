# aioverload-bridge

The bridge sidecar of the AiOverload platform (ADR-0015, ADR-0019): exactly one bridge per agent deployment, the only credentialed path between the agent and the platform.

The agent has no route to NATS, no DNS for it, and no credentials anywhere it can read — the bridge is the deployment's single door, and it is thin glue over the org's published libraries: the events crate's command guard and bus, iam's public-key verifier and audit publisher, async-nats underneath. It holds no store of its own: no database, no run/session journal, nothing token-shaped on disk.

## One deployment, two shapes

An AgentDeployment has exactly one bridge and one agent (ADR-0019 §1):

- **D1 — external containerized agent.** The agent dials the bridge at the well-known alias `bridge` on the environment network; the bridge never initiates connections into the environment. The bridge relays frames.
- **D2 — own harness.** The harness daemon is a control-plane service, so the bridge's adjacency is logical: it relays between the bridge subjects and the harness session face on the platform bus, reusing the caller's command id as the harness envelope id — a duplicate replays from the harness session journal with no second turn.

## One agent-facing protocol

The agent-facing wire is **one** versioned JSON-lines protocol ([`contracts/wire.json`](contracts/wire.json), committed): `hello` (protocol version, deployment id, agent alias), `message`, `output`, `done`, `error`, `stop`, `stopped`. ACP, A2A and AG-UI are deliberately not spoken here — future adapters translate into these frames instead of adding parallel protocols. A line over the byte cap, an unknown frame or a version mismatch is a protocol error.

## The platform-facing command face

The bridge serves `bridge.v0.deployment.<id>.cmd.{message,stop}` as guarded NATS commands (ADR-0013, ADR-0016) over a JetStream WorkQueue durable (`BRIDGE_CMD`, 900 s duplicate window), one durable per deployment filtered to its own subtree. The composition is the org reference: caller proofs verify against iam's public key, delegation chains introspect over iam's API, Cedar decides on the committed baseline ([`contracts/cedar/`](contracts/cedar), generated from the same contracts committed at [`contracts/commands.json`](contracts/commands.json)), and every decision lands on the platform's single audit trail.

- **The owner gate needs no store.** The immutable `owner_id` is injected into the bridge config at composition (from the launcher's verified run ownership, never from a payload) and resolved fresh at every decision — one bridge, one deployment, one owner.
- **Replies, outputs, status** ride `bridge.v0.deployment.<id>.evt.{reply,output,status}` under the `BRIDGE_EVT` limits stream: replies carry `correlation_id` = the command id, outputs carry correlation and causation chained to the causing command. A disconnected caller resumes by re-attaching a durable consumer from its last ack.
- **Idempotence is a best-effort in-memory dedup.** A duplicate command id replays the recorded reply without re-reaching the agent. A bridge restart empties the map, so a restart mid-turn may re-deliver to the agent — the accepted, documented slice limit (a durable bridge journal would be the concurrent store ADR-0015 §3 forbids; for D2 the harness journal is the authoritative dedup).
- **Fail-closed everywhere.** Bridge down → commands wait in the stream and the caller's bounded reply wait fails honestly; agent disconnected → the message fails honestly, never buffered to a dead agent; undeclared subject → denied before anything runs.

## One credential per deployment

A D1 bridge calls no service command face: it holds only its NATS credential and its config. A D2 bridge additionally holds the deployment principal's API key — injected at composition, memory only, never logged, never persisted:

- the **chained exchange** (`POST /v0/tokens/exchange` with the key and the config's `delegation_id`) mints the token the per-command proofs ride — the `delegation_id` field is ADR-0019 decision 5, additive and forward-compatible (today's iam ignores it; the live chained-exchange proof lands with the iam lane);
- **renewal at half-life** keeps the token fresh; a revoked delegation denies the next exchange, so renewal dies with the delegation and commands start failing honestly at the proof mint;
- **per-command proofs** (`POST /v0/command-proofs`, ≤ 60 s, bound to the exact subject and payload hash) authenticate every relayed harness command.

**Named seam — the NATS credential's transport.** async-nats 0.50 ignores `user:pass` URL userinfo when connecting, and events' `BusOptions` carries no user/password path (its credentials file is the nkeys/user_jwt shape, which needs the deferred operator mode) — so an `EventBus` cannot yet present a scoped user/password credential. The additive events change (`BusOptions` user/password, or a `ConnectOptions` passthrough) is the named follow-up that lets the bridge run under its scoped credential; until then the slice's buses are engine-internal Docker networks, and the credential model is proven server-side by the ACL probe suite (`tests/isolation.rs`).

## Configuration

Everything arrives from the `BRIDGE_*` environment, injected by the backend at composition: `BRIDGE_DEPLOYMENT_ID`, `BRIDGE_OWNER_ID`, `BRIDGE_SHAPE` (`d1`/`d2`), D1's `BRIDGE_AGENT_ALIAS` and `BRIDGE_LISTEN_ADDR`, D2's `BRIDGE_SESSION_ID`, `BRIDGE_DELEGATION_ID` and `BRIDGE_API_KEY`, plus `BRIDGE_IAM_URL`, `BRIDGE_NATS_URL`, `BRIDGE_TOKEN_PUBLIC_KEY` and the stream/durable/timeout overrides. The config's `Debug` redacts the API key and the NATS password; secrets never live in committed files.

## Tests

Unit tests cover the wire codec, the config redaction, the dedup and the committed contracts (drift-gated: `UPDATE_CONTRACTS=1 cargo test` regenerates `contracts/`). Integration suites boot the real stack — real NATS and Postgres via bollard, the real iam in-process:

- `tests/face.rs` — the guard matrix: owner allows, a valid non-owner is denied (audited, no reply), a duplicate executes once, a disconnected caller resumes from `BRIDGE_EVT`, a down bridge fails the bounded wait honestly and the queue drains on return, a wrong-audience proof is denied, stop relays;
- `tests/relay_d1.rs` — the wire flow: handshake validation, message/output/done, stop/stopped, honest disconnects and replacement;
- `tests/relay_d2.rs` — the harness relay against a contract-honoring fake face with proofs verified by iam's real public key: the same command id end to end, the bounded wait, and the chained-token compatibility via the existing `POST /v0/delegations` agent token;
- `tests/credentials.rs` — a fake iam honoring the chained-exchange contract: renewal at half-life, failed-renewal recovery, and no secret in the captured logs;
- `tests/isolation.rs` — two deployments on one bus with test-rendered ACLs (the spike pattern): cross-deployment publish/subscribe refused by name, caller commands never crossing, one stop leaving the other deployment working.

## Gates

CI mirrors the siblings: `fmt`, `clippy --all-targets -D warnings`, `test` (unit + the real-stack integration suites, plus the doc gate), and `cargo audit` with the org's accepted advisory. Locally: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps && cargo audit --ignore RUSTSEC-2026-0620`.

## License

Apache-2.0.
