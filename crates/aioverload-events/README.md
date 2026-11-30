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

## The schema contract gate

The JSON Schemas of the envelope and of every lifecycle payload are generated from the
Rust types (schemars) and committed under [contracts/schemas/](contracts/schemas/).
`tests/schemas.rs` regenerates them and fails on any drift:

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
| `name` | client name for observability | none |
| `request_timeout` | timeout for request-reply calls and JetStream control calls | 5s |

- Reconnect handling is the client's: after a server restart it reconnects indefinitely
  with backoff, re-establishes subscriptions and buffers publishes while disconnected.
  `EventBus::connection_state()` exposes the state for health checks.
- Retries and the delay between them are per request-reply call
  (`rpc::RpcOptions`, default 2 retries, 200 ms apart); the timeout is the bus-level
  `request_timeout`, one knob shared with JetStream control calls.
- Integration tests run a real NATS with JetStream enabled
  (testcontainers, `nats` image); the reconnect test binds a fixed host port because
  Docker re-randomizes dynamic ports on restart.

## Telemetry

This crate is instrumented with the `tracing` re-exported by `aioverload-shared` and
never installs a subscriber itself: call `aioverload_shared::init` in the host
application, and the library's spans (`events.connect`, `events.publish`,
`events.jetstream.publish`, ...) and events flow into that subscriber, OTLP included.

Errors follow the shared convention: `SharedResult<T>` — plain
`Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

## Builds

The crate depends on its sibling `aioverload-shared` through a path dependency
(`../aioverload-shared`), so both repositories must sit side by side locally — CI
fetches the sibling and places it next to the checkout. Git dependencies replace the
path once the repositories are pushed.

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io
publishing); the crate is consumed as a git dependency, never from crates.io.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
