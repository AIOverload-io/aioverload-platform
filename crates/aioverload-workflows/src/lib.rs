//! aioverload-workflows: durable workflow orchestration for the AiOverload
//! platform (ADR-0018). Versioned `WorkflowDefinition`s as data, one generic
//! DBOS interpreter, a guarded dual-face HTTP + NATS API, approvals on iam,
//! and effects via guarded journaled NATS commands.
//!
//! The engine (`dbos`, exact-pinned) owns the `dbos` schema — the sole
//! execution-state authority. This crate owns only immutable definitions,
//! the execution ownership projection, approval tasks and the command
//! journal.

pub mod agent;
pub mod bootstrap;
pub mod canonical;
pub mod commands;
pub mod config;
pub mod contracts;
pub mod definition;
pub mod effects;
pub mod engine;
pub mod events;
pub mod guard;
pub mod http;
pub mod ids;
pub mod interpreter;
pub mod openapi;
pub mod ops;
pub mod outbox;
pub mod replicas;
pub mod store;

pub use aioverload_shared::SharedResult;

/// The service name traces, events and audit carry.
pub const SERVICE: &str = "workflows-service";
