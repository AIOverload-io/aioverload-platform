//! Event-driven library for the AiOverload platform, NATS first.
//!
//! Everything a service needs to take part in the platform's event backbone:
//!
//! - [`subject`]: the typed subject scheme `<domain>.v<version>.<event>`, built and
//!   validated so producers and consumers cannot drift apart.
//! - [`events`]: the common envelope every event travels in (id, source, correlation
//!   and causation ids, timestamp, schema version, typed payload).
//! - [`bus`]: [`EventBus::connect`], the single entry point to NATS, with typed
//!   publish and subscribe. Credentials issued by IAM plug in through
//!   [`bus::BusOptions`].
//! - [`rpc`]: request-reply with timeout and retry for the few synchronous
//!   service-to-service calls.
//! - [`stream`]: a JetStream wrapper — streams, durable consumers, publish with ack,
//!   replay from the beginning.
//! - [`lifecycle`]: the canonical lifecycle events every platform service shares.
//! - [`command`]: guarded commands on resource-scoped subjects — the
//!   `<domain>.v0.<kind>.<id>.cmd.<verb>` scheme, the action/resource/who
//!   contracts, the publisher proof publication (ADR-0016).
//! - [`command_guard`]: the consumer-side command guard — proof verification,
//!   delegation chain, Cedar decision, audit and idempotence, fail closed.
//! - [`action`]: the generic action wire of ADR-0023 — `ActionCommand` /
//!   `EffectOutcome` and the connector-segment subject helpers, so a
//!   connector never imports the orchestrator.
//! - [`schema`]: the JSON Schema contracts between producers and consumers, committed
//!   under `contracts/schemas/` and diffed in CI.
//!
//! # Quickstart
//!
//! ```no_run
//! # use aioverload_events::{
//! #     bus::EventBus, events::EventEnvelope, lifecycle,
//! #     subject::{Subject, SubjectFilter, Version},
//! # };
//! # async fn demo() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! // Connect — the single entry point to NATS. IAM-issued scoped credentials plug in
//! // through BusOptions when they exist:
//! //   EventBus::connect(BusOptions::new("nats://cluster:4222").with_credentials_file(creds))
//! let bus = EventBus::connect("nats://127.0.0.1:4222").await?;
//!
//! // Publish a lifecycle event on a typed, versioned subject.
//! let subject = Subject::new("sandbox", Version::V0, "env.created")?;
//! let env_created = lifecycle::EnvCreated {
//!     env_id: uuid::Uuid::now_v7(),
//!     name: "demo-env".into(),
//!     image: "python:3.13".into(),
//!     metadata: Default::default(),
//! };
//! bus.publish(&subject, &EventEnvelope::new("sandbox-service", env_created)).await?;
//!
//! // Subscribe with the same typed scheme.
//! let filter = SubjectFilter::new("sandbox.v0.env.>")?;
//! let mut events = bus.subscribe::<lifecycle::EnvCreated>(&filter).await?;
//! while let Some(event) = futures::StreamExt::next(&mut events).await {
//!     let event = event?;
//!     println!("{}: {}", event.subject, event.envelope.source);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Telemetry
//!
//! This crate is instrumented with the `tracing` it re-exports through
//! [`aioverload_shared`]: spans and events flow into whatever subscriber the
//! embedding application installs. The library never installs a subscriber itself —
//! call [`aioverload_shared::init`] in the host application, and this crate's
//! telemetry (including OTLP export) flows into it.
//!
//! The transport stays swappable behind the same API: today everything rides on
//! [`EventBus::connect`], tomorrow another transport can sit behind it.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod action;
pub mod bus;
pub mod command;
pub mod command_guard;
pub mod events;
pub mod lifecycle;
pub mod outbox;
pub mod rpc;
pub mod schema;
pub mod stream;
pub mod subject;
pub mod ticks;

pub use bus::{BusOptions, EventBus, InitialConnectRetry, Received};
pub use command::{CommandContract, CommandRegistry, CommandReply, CommandWho};
pub use command_guard::{CommandGuard, CommandRequest};
pub use events::{EventEnvelope, SCHEMA_VERSION};
pub use subject::{Subject, SubjectBuilder, SubjectFilter, Version};

// One version-sensitive copy of the shared plumbing, re-exported so consumers see
// the same types this crate uses in its signatures.
pub use aioverload_shared::SharedResult;
