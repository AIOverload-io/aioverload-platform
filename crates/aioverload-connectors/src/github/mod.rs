//! The GitHub connector (ADR-0022, ADR-0023, ADR-0026, ADR-0035 §6): the
//! first vendor — a GitHub App integration over the neutral library. Two
//! independent trigger families (the triage `issues.labeled` with the
//! configured triage label, and the per-repository opt-in import family
//! `issues.opened` / `edited` / `closed` / `reopened`) and three
//! deterministic actions (`issue.comment`, `github.repo.snapshot`,
//! `github.pull_request.publish`). It never decides control flow: it maps
//! verified deliveries to idempotent start or import commands and executes
//! the actions behind the connector journal.
//!
//! - [`manifest`]: the committed ConnectorManifest, validated at boot.
//! - [`config`]: the `GITHUB_CONNECTOR_`-prefixed configuration, redacted —
//!   including the allowlisted repository catalog of ADR-0026 §4.
//! - [`client`]: the GitHub App API client (RS256 App JWT, installation
//!   tokens, the issue-comment and Git Data calls) — reqwest only, no SDK,
//!   no PAT.
//! - [`trigger`]: the webhook ingress handler (the vendor half).
//! - [`import`]: the import trigger family's payload mapping (ADR-0035 §6).
//! - [`actions`]: the action dispatch and the guarded consumer wiring.
//! - [`comment`]: the `issue.comment` action handler.
//! - [`snapshot`]: the `github.repo.snapshot` action handler (ADR-0026 §3).
//! - [`retention`]: the snapshot retention sweep (ADR-0027 §5) — disabled
//!   by default, tombstone-first, resurrection-safe.
//! - [`publish`]: the `github.pull_request.publish` action handler
//!   (ADR-0026 §3, §5).
//! - [`contracts`]: the committed contract documents.

pub mod actions;
pub mod client;
pub mod comment;
pub mod config;
pub mod contracts;
pub mod import;
pub mod manifest;
pub mod publish;
pub mod retention;
pub mod snapshot;
pub mod trigger;

/// The connector id — the exact subject segment of its action commands
/// (`workflows.v0.action.github.<step_execution_id>.cmd.invoke`).
pub const CONNECTOR: &str = "github";
/// The connector's service name traces, events and audit carry.
pub const SERVICE: &str = "github-connector";
/// The issue-comment action (ADR-0022 §7).
pub const ACTION_ISSUE_COMMENT: &str = "issue.comment";
/// The repository-snapshot action (ADR-0026 §2, §3).
pub const ACTION_REPO_SNAPSHOT: &str = "github.repo.snapshot";
/// The pull-request-publish action (ADR-0026 §2, §3, §5).
pub const ACTION_PULL_REQUEST_PUBLISH: &str = "github.pull_request.publish";
