//! The AiOverload bridge sidecar (ADR-0015, ADR-0019): exactly one bridge
//! per agent deployment, the only credentialed path between the agent and
//! the platform.
//!
//! The bridge is thin glue over the org's published libraries — the events
//! crate's command guard and bus, iam's public-key verifier and audit
//! publisher, async-nats underneath — and holds no store of its own:
//!
//! - [`wire`] — the one agent-facing protocol: versioned JSON-lines frames
//!   (`hello`, `message`, `output`, `done`, `error`, `stop`, `stopped`),
//!   with the committed schema at `contracts/wire.json`.
//! - [`config`] — the env-driven, redacted configuration injected at
//!   composition: deployment id, immutable owner id, shape (D1 external
//!   agent / D2 own harness), the shape's coordinates, iam and NATS.
//! - [`face`] — the platform-facing NATS command face:
//!   `bridge.v0.deployment.<id>.cmd.{message,stop}` on the `BRIDGE_CMD`
//!   WorkQueue stream, guarded by the events command guard with the owner
//!   gate resolved from the config, replies/outputs/status on
//!   `bridge.v0.deployment.<id>.evt.*` under the `BRIDGE_EVT` limits
//!   stream. Contracts committed at `contracts/commands.json` and
//!   `contracts/cedar/`.
//! - [`relay`] — the two shapes: D1 relays frames with the agent-dialed
//!   connection, D2 relays commands to the harness session face reusing
//!   the caller's command id as the harness envelope id.
//! - [`credentials`] — the D2 deployment credential in memory only: the
//!   chained token exchange, renewal at half-life, per-command proof
//!   mints. Nothing token-shaped is ever persisted or logged.
//!
//! Explicitly out of scope for the slice (ADR-0019 §8): Kubernetes, any
//! backend beyond local Docker, ACP/A2A/AG-UI adapters, workflows and
//! connectors, operator-mode NATS, and sandbox-tool bearer propagation.

#![deny(missing_docs)]

pub mod config;
pub mod credentials;
pub mod face;
pub mod relay;
pub mod wire;
