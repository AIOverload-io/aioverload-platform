# aioverload-events

Event-driven library for the AiOverload platform, NATS first: typed versioned subjects, a common event envelope, request-reply with timeout and retry, JetStream durable streams, the canonical lifecycle events every service shares, and the JSON Schema contracts that keep producers and consumers honest.

Everything rides on one entry point, [`EventBus::connect`](src/bus.rs); the transport stays swappable behind the same API.

## Quickstart

```rust
use aioverload_events::{
    bus::{BusOptions, EventBus},
    events::EventEnvelope,
    lifecycle::{self, EnvCreated},
    subject::{Subject, SubjectFilter, Version},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Plain URL for local development...
    let bus = EventBus::connect("nats://127.0.0.1:4222").await?;

    // ...or full options when IAM has issued scoped credentials:
    // let bus = EventBus::connect(
    //     BusOptions::new("nats://cluster:4222")
    //         .with_name("sandbox-service")
    //         .with_credentials_file("/run/secrets/nats.creds"),
    // ).await?;
    // ...or static user/password credentials (never logged, validated at connect):
    // let bus = EventBus::connect(
    //     BusOptions::new("nats://cluster:4222").with_user_and_password("bridge", "s3cret"),
    // ).await?;

    // Publish a lifecycle event on a typed, versioned subject.
    let subject = lifecycle::ENV_CREATED.subject()?;
    bus.publish(&subject, &EventEnvelope::new("sandbox-service", EnvCreated {
        env_id: uuid::Uuid::now_v7(),
        name: "demo-env".into(),
        image: "python:3.13".into(),
        metadata: Default::default(),
    })).await?;

    // Subscribe with the same typed scheme.
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;
    while let Some(event) = futures::StreamExt::next(&mut events).await {
        let event = event?;
        println!("{} emitted by {}", event.subject, event.envelope.source);
    }
    Ok(())
}
```

## The subject scheme

Every event travels on a subject of the form `<domain>.v<version>.<event>`:

```
sandbox.v0.env.created      iam.v0.audit.allow      bridge.v0.session.create
agent.v0.launched           session.v0.started      run.v0.completed
```

- [`Subject`](src/subject.rs) values are built and validated on construction (`Subject::new`,
  `Subject::parse`, or the typed builder), so a producer cannot publish on a malformed or
  unversioned subject. Segments are lowercase `[a-z0-9_-]`.
- [`SubjectFilter`] is the consumer side, with the usual NATS wildcards: `*` matches one
  segment, `>` matches one or more trailing segments (`sandbox.v0.env.>`).
- The version segment pins the payload contract. A breaking change to an event must land
  as a new version segment — `v1` published next to `v0`, serving both until consumers
  migrate — never as an edit of what `v0` means.

## The event envelope

Every event travels in the same [envelope](src/events.rs): a UUID v7 `id`, the emitting
`source`, optional `correlation_id` and `causation_id` (built automatically through
`EventEnvelope::next` when services chain events), an RFC 3339 `timestamp`, the envelope
`schema_version` and the typed `payload`. On the wire it is JSON with snake_case fields.

## Lifecycle events

The canonical events every platform service shares (the [registry](src/lifecycle.rs) is
data; schemas are generated from it):

| Event | Subject | Payload type |
|---|---|---|
| env created | `sandbox.v0.env.created` | `EnvCreated` |
| env ready | `sandbox.v0.env.ready` | `EnvReady` |
| env destroyed | `sandbox.v0.env.destroyed` | `EnvDestroyed` |
| agent launched | `agent.v0.launched` | `AgentLaunched` |
| session started | `session.v0.started` | `SessionStarted` |
| run completed | `run.v0.completed` | `RunCompleted` |

Each payload carries the essential ids plus a free-form `metadata` map, so a service can
attach extension data without inventing a new event type.

## Request-reply, JetStream

- [`rpc`](src/rpc.rs): request-reply with a timeout and bounded retries (`EventBus::request`,
  `EventBus::serve` for the responder side). Transport failures are retried; handler errors
  are valid responses and are not. A reply that cannot be sent is logged and skipped —
  the responder loop always keeps serving.
- [`stream`](src/stream.rs): JetStream wrapper — declarative `StreamSpec`/`ConsumerSpec`,
  `get_or_create_stream` at startup, publish with a `PublishAck` (`publish_with_id` adds a
  `Nats-Msg-Id` so the stream's `duplicate_window` actually deduplicates), durable consumers
  that replay the whole history when they are new and resume when they exist, explicit acks
  with `ack_wait` redelivery. A message that cannot be parsed surfaces as
  `ConsumeError::Malformed` carrying the raw JetStream message, so poison messages can be
  skipped or terminated instead of redelivering forever.

## Guarded commands (ADR-0016)

Commands — one service asking another to *do* something — ride resource-scoped subjects of
the form `<domain>.v0.<kind>.<resource_id>.cmd.<verb>` (`sandbox.v0.env.<id>.cmd.exec`),
declared per verb as action/resource/who contracts ([`command`](src/command.rs)). A
received command is a Cedar decision before it is anything else, and its publisher is
*proven*, never asserted:

- **Publication** (`EventBus::publish_command`, `EventBus::request_command`): the exact
  payload bytes are hashed (SHA-256), a short-lived (≤ 60 s) proof is minted by IAM
  (`POST /v0/command-proofs`) bound to the exact subject (`aud`) and payload hash, and the
  proof travels in the `x-aioverload-publisher-proof` header with `Nats-Msg-Id` set to the
  envelope id (the stream deduplicates transport retries — a bounded shortcut, never the
  mechanism). The proof is a credential until expiry: never logged, never persisted.
- **Consumption** ([`command_guard::CommandGuard`](src/command_guard.rs)): verify the proof
  through the `ProofVerifier` port (IAM's public-key `TokenVerifier` in production),
  recompute the bindings against the received subject and bytes, verify an agent's
  ADR-0012 delegation chain through the `DelegationSource` port (a chain-valid agent
  evaluates on behalf of its delegator, roles stripped), run the Cedar decision over the
  command contract, audit — an allow that cannot be audited is withdrawn — and only then
  let the service's `IdempotencyStore` decide: replay a recorded outcome, wait, or execute.
  The store is the only idempotence authority; the guard's jti cache is best-effort.
- **Topology**: commands ride WorkQueue-retention streams (facts ride Limits streams —
  never the same stream), and every instance of the owning service joins the *same* queue
  group (core) or durable name (JetStream), so each command is processed exactly once.
- **Responses** are exactly two patterns: request-reply on the `_INBOX` reply subject with
  `command_id` as the correlation id, or a correlated lifecycle event. `_INBOX.>` is an
  unguessable capability, not a confidentiality boundary.

The ports keep the crate IAM-free (IAM already depends on this crate): services compose
IAM's verifier, introspection, authorizer and audit publisher behind them — the
integration tests wire exactly that, against the real IAM.

## The generic action wire (ADR-0023 §4)

Commands a connector executes ride the connector-segment form of the
command subjects — [`action`](src/action.rs):

- **Invoke**: `workflows.v0.action.<connector>.<step_execution_id>.cmd.invoke`
  ([`action_invoke_subject`](src/action.rs), built on
  [`command::connector_command_subject`](src/command.rs)) — the exact
  subject an orchestrator publishes and the connector's durable consumes.
- **Outcome**: `workflows.v0.action.<connector>.<step_execution_id>.evt.completed`
  ([`action_completed_subject`](src/action.rs)) — the correlated result the
  waiting step reads on the effects stream.

The connector segment (`[a-z0-9_-]`, wildcards refused) scopes each
connector to its own exact subject subtree, so streams, durables and
transport ACLs stay per-connector; the guard's contract is
`ConnectorAction` with any verified publisher (ADR-0022 §6). The payloads
— [`ActionCommand`](src/action.rs) (the step execution id, the execution
and step ids, the [`ActionSpec`](src/action.rs) connector/operation/params
call, the execution view) and [`EffectOutcome`](src/action.rs) (success or
a deterministic error, never an engine retry) — are the wire types a
connector compiles against: a connector never imports the orchestrator or
its engine.

The same module carries the **change-set artifact payload** (ADR-0026
§3): [`ChangeSet`](src/action.rs) — full files (base64) plus deleted
paths, never diffs — the provider-neutral hand-off between the launcher's
collect and a connector's publish. It never rides a subject (the object
store carries it between the two boundaries) and both sides validate it:
relative paths only (no `..`, nothing under `.aioverload/`), no path
changed or deleted twice, at most 100 paths, 512 KiB decoded per file and
2 MiB decoded in total.

## The schema contract gate

The JSON Schemas of the envelope, of the command reply, of the action
wire's command and outcome payloads, of the change-set artifact payload,
and of every lifecycle payload are generated from the Rust types
(schemars) and committed under
[contracts/schemas/](contracts/schemas/). `tests/schemas.rs` regenerates
them and fails on any drift:

```
UPDATE_SCHEMAS=1 cargo test --test schemas   # regenerate after an intentional change
```

A failing diff means a producer changed a payload without regenerating — or a breaking
change that must instead land as a new subject version segment (`v1` next to `v0`).

## Bus options and resolution notes

`BusOptions` (all optional except the URL):

| Option | Meaning | Default |
|---|---|---|
| `url` | NATS server URL, e.g. `nats://127.0.0.1:4222` | required |
| `credentials_file` | nkeys `.creds` file (account JWT + seed) issued by IAM; the server enforces the principal's scoped subjects | none |
| `username` / `password` | static user/password pair (`with_user_and_password`), for servers with `--user/--pass` or an `authorization` block with per-user subject permissions | none |
| `name` | client name for observability | none |
| `request_timeout` | timeout for request-reply calls and JetStream control calls | 5s |
| `initial_connect_retry` | bounded retry of the initial connection establishment (`with_initial_connect_retry(retries, delay)`), for a service that may boot before its bus networking is wired; a zero delay with retries is rejected at connect time | none (fail-fast) |

Credential rules:

- The pair and the credentials file are mutually exclusive; a pair with only one half
  set, or combined with a credentials file, is rejected at connect time with an error
  that names the problem and never echoes the secret.
- The password never appears in `Debug` (`<redacted>`), in errors, or in this crate's
  logs, and nothing leaks at the client's DEBUG level and above. One upstream limit:
  async-nats 0.50 logs the raw CONNECT frame at TRACE, password included — never
  enable TRACE on `async_nats` in production.
- The async-nats client ignores `user:password` userinfo embedded in the URL; the
  explicit pair is the only supported path.
- This is static server-side authentication, not operator mode: there is no account
  JWT, no instant credential invalidation — cutting access means changing the server
  config (or stopping it), and scoped, IAM-issued nkeys credentials remain the
  platform path for principals.

### The module config path: `BusConfig`

The modules hosted by `aioverload-app` (launcher, workflows, workitems,
sandbox, github-connector) and the separately deployed harness embed one
shared `bus::BusConfig` as their `[events]` section — `nats_url` plus the
optional static identity `nats_user` / `nats_password` (or
`nats_credentials_file`, never both) — so the pair validation, the secret
redaction and the mapping onto named `BusOptions`
(`config.events.bus_options(SERVICE)`) live exactly once, here. The layered
env names follow each module's prefix, e.g. `LAUNCHER_EVENTS__NATS_USER` /
`LAUNCHER_EVENTS__NATS_PASSWORD`; iam-server's `[nats]` section maps its
`url`/`user`/`password`/`credentials_file` onto the same type. An incomplete
pair fails the service's boot validation before any connection is dialed.
The per-service identities and exact subject ACLs of the Compose stack are a
deployment concern layered on top of this wiring, not part of it.

- Reconnect handling is the client's: after a server restart it reconnects indefinitely
  with backoff, re-establishes subscriptions and buffers publishes while disconnected.
  `EventBus::connection_state()` exposes the state for health checks.
- The *initial* connect is fail-fast by default. A service that may boot before its
  bus is reachable opts into a bounded establishment retry
  (`with_initial_connect_retry`): only the dial is retried — credential and options
  errors fail at once, and an authentication or authorization refusal
  (`ConnectErrorKind::Authentication`/`AuthorizationViolation`, the classification
  async-nats' own reconnect loop uses) is never retried — the budget is explicit and
  the exhaustion error names it (`... after N retries`). async-nats' own
  `retry_on_initial_connect` retries forever, which is why the bounded loop lives
  here; past a successful connect, reconnects stay the client's job.
- Wherever the bus prints the server URL — logs, errors, `Debug` — any userinfo is
  redacted (`nats://user:***@host`); the async-nats client ignores URL userinfo
  anyway, the explicit pair is the only credential path.
- Retries and the delay between them are per request-reply call
  (`rpc::RpcOptions`, default 2 retries, 200 ms apart); the timeout is the bus-level
  `request_timeout`, one knob shared with JetStream control calls.
- Integration tests run a real NATS with JetStream enabled
  (testcontainers, `nats` image); the reconnect test binds a fixed host port because
  Docker re-randomizes dynamic ports on restart. The initial-connect tests prove a
  connect attempted before the server exists succeeds once it starts, that the
  default stays fail-fast and that retry exhaustion is bounded and honest. The auth
  tests run NATS with static
  credentials and with an `authorization` config file to prove per-user subject
  permissions, credential refusal, and that no error, `Debug` output or log line
  (DEBUG and above) contains the password.

## Telemetry

This crate is instrumented with the `tracing` re-exported by `aioverload-shared` and
never installs a subscriber itself: call `aioverload_shared::init` in the host
application, and the library's spans (`events.connect`, `events.publish`,
`events.jetstream.publish`, ...) and events flow into that subscriber, OTLP included.

Errors follow the shared convention: `SharedResult<T>` — plain
`Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

## Builds

The crate is a workspace member: it consumes its sibling
`aioverload-shared` as a workspace path dependency
(`crates/aioverload-shared`), and the workspace's IAM crates are its
dev-dependencies for the command-guard integration tests — one checkout,
no side-by-side layout needed.

Releases are automated by release-plz (git-only: git tags + GitHub
Releases, no crates.io publishing); the crate is consumed by path inside
the workspace, never from crates.io.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
