//! aioverload-workitems: the agent-native work-item service (ADR-0025). The
//! provider-neutral WorkItem domain — the type catalog, the Epic→Story
//! hierarchy, the status machines, reporter/assignee/delegation references,
//! agent proposals and the append-only activity history — with dual guarded
//! HTTP/NATS faces over one ops layer. workflows owns Jobs and execution
//! state; workitems stores only foreign UUIDs. No vendor fields, no
//! `WorkItemProvider` trait: the future Jira integration arrives through
//! aioverload-connectors with the same contract.

pub mod action;
pub mod bootstrap;
pub mod commands;
pub mod config;
pub mod contracts;
pub mod events;
pub mod guard;
pub mod http;
pub mod ids;
pub mod openapi;
pub mod ops;
pub mod outbox;
pub mod reconcile;
pub mod start;
pub mod status;
pub mod store;
pub mod types;

pub use aioverload_shared::SharedResult;

/// The service name traces, events and audit carry.
pub const SERVICE: &str = "workitems-service";
