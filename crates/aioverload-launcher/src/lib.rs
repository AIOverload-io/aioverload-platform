//! Agent launcher for AiOverload: launch and configure agents through
//! existing harnesses — the adapter registry where any ACP-speaking
//! harness runs with zero custom adapter, curated adapters only where a
//! CLI needs output parsing (ADR-0005).
//!
//! Everything a launch is arrives as data: the harness catalog
//! (`catalog/harnesses.toml` — committed, with configured extras layered on
//! top) and the launch profiles (layered config: model flags, credential
//! environment, delegated scopes, the sandbox manifest). The launch
//! pipeline ([`launch`]) is the whole story of one launch: authorize (the
//! guard), mint the delegated agent token and its NATS credentials, create
//! and provision the sandbox environment, spawn the harness, emit
//! `agent.v0.launched`, stream the output, record the artifacts, destroy
//! the environment on exit, emit `run.v0.completed` — every transition
//! recorded in Postgres so a crashed launcher resumes from the store
//! ([`launch::Launcher::reconcile`]).
//!
//! The daemon binary serves the five-route launch API ([`http`]) with
//! `/v0` declared in-router (the sibling pattern): every route behind the real iam guard
//! ([`guard`]), every route carrying its action/resource contract
//! ([`openapi`]), the Cedar baseline generated from those contracts
//! committed under `contracts/cedar/`.
//!
//! # Quickstart
//!
//! ```text
//! aioverload-launcher --config launcher.toml
//! ```
//!
//! Launch a run through the API (the token comes from iam's exchange):
//!
//! ```no_run
//! # use aioverload_launcher::SharedResult;
//! # async fn demo() -> SharedResult<()> {
//! # let caller_token = String::new();
//! let launcher = aioverload_launcher::IamClient::new(
//!     "http://127.0.0.1:8080",
//!     std::time::Duration::from_secs(2),
//!     std::time::Duration::from_secs(5),
//! )?;
//! // POST /v0/agents with the caller's bearer token launches the run
//! # Ok(())
//! # }
//! ```
//!
//! # Telemetry
//!
//! This crate is instrumented with the `tracing` re-exported by
//! [`aioverload_shared`] and never installs a subscriber itself: the
//! daemon binary calls [`aioverload_shared::init`] at startup, and this
//! crate's spans (`launcher.launch`, ...) flow into it.
//!
//! Errors follow the shared convention: `SharedResult<T>` — plain
//! `Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod artifacts;
pub mod bootstrap;
pub mod commands;
pub mod config;
pub mod deployment;
pub mod guard;
pub mod harnesses;
pub mod http;
pub mod launch;
pub mod openapi;
pub mod outbox;
pub mod retention;
pub mod state;

pub use aioverload_shared::SharedResult;
pub use launch::IamClient;
