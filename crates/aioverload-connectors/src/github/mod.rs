//! The GitHub connector (ADR-0022, ADR-0023): the first vendor — a GitHub
//! App integration over the neutral library. Exactly one configurable
//! trigger (`issues.labeled` with the configured triage label) and one
//! deterministic action (`issue.comment`). It never decides control flow:
//! it maps verified deliveries to idempotent start commands and executes
//! the one action behind the connector journal.
//!
//! - [`manifest`]: the committed ConnectorManifest, validated at boot.
//! - [`config`]: the `GITHUB_CONNECTOR_`-prefixed configuration, redacted.
//! - [`client`]: the GitHub App API client (RS256 App JWT, installation
//!   tokens, marker search, comment create) — reqwest only, no SDK, no PAT.
//! - [`trigger`]: the webhook ingress handler (the vendor half).
//! - [`comment`]: the `issue.comment` action handler.
//! - [`contracts`]: the committed contract documents.

pub mod client;
pub mod comment;
pub mod config;
pub mod contracts;
pub mod manifest;
pub mod trigger;

/// The connector id — the exact subject segment of its action commands
/// (`workflows.v0.action.github.<step_execution_id>.cmd.invoke`).
pub const CONNECTOR: &str = "github";
/// The connector's service name traces, events and audit carry.
pub const SERVICE: &str = "github-connector";
/// The one action the connector ships.
pub const ACTION_ISSUE_COMMENT: &str = "issue.comment";
