//! aioverload-connectors: vendor-boundary connectors for the AiOverload
//! platform (ADR-0023). One crate — a vendor-neutral library, vendor
//! modules, and independently deployable binaries. Connectors are vendor
//! adapters, not orchestration: they run **out of process** from
//! aioverload-workflows and speak only the guarded, journaled NATS action
//! wire of aioverload-events (`ActionCommand`/`EffectOutcome`, the
//! connector-segment subjects). A connector never imports the orchestrator
//! or its engine, and no agent ever sees a connector credential.
//!
//! The neutral library is exactly what the first vendor (GitHub) uses —
//! never speculated ahead:
//!
//! - [`ingress`]: the public webhook boundary — raw-body HMAC-SHA256,
//!   constant-time, 1 MiB, and the response vocabulary.
//! - [`store`]: the delivery ledger (audit and fast path, **never a gate**)
//!   and the connector command journal (its own idempotence authority).
//! - [`start`]: the idempotent start client — deterministic ids, the
//!   guarded journaled start command, the bounded reply wait.
//! - [`import`]: the durable external work-item import client (ADR-0035
//!   §6) — the guarded journaled import command, the bounded PublishAck
//!   before the 202, never a business-reply wait.
//! - [`consumer`]: the guarded action consumer — the hold/lease/ack_wait
//!   budget, the short-retry rule, the outcome publish and replay.
//! - [`ids`]: the deterministic UUIDv5 derivations.
//! - [`config`]: the redacted-secret configuration helper.
//!
//! Adding a vendor = one module + one binary + one manifest, with zero
//! neutral-library change. The first vendor is [`github`].

pub mod config;
pub mod consumer;
pub mod github;
pub mod guard;
pub mod ids;
pub mod import;
pub mod ingress;
pub mod start;
pub mod store;

pub use aioverload_shared::SharedResult;
