//! The AiOverload harness: the agent runtime the platform owns end to end.
//!
//! Everything a harness is, as data and thin glue: providers are catalog
//! entries over `rig` (Mistral, OpenAI-compatible, Anthropic, local —
//! one integration, every provider, selected per session), tools are
//! data — the committed `catalogs/tools.json` built-ins (`echo`, and
//! `exec`/`read_file`/`write_file` running inside the session's sandbox
//! environment through the sandbox client, with the caller's own
//! token), plus any MCP server declared in the configuration
//! ([`tools::mcp`]) — and every tool call is a Cedar decision
//! through the platform's iam authorizer, deny by default, audited on
//! the bus ([`permissions`]).
//!
//! A [`session::SessionRecord`] is the unit everything talks to: history, the
//! active turn, streaming events in the codex taxonomy adopted by
//! ADR-0011 ([`session::SessionEvent`]) on versioned NATS subjects
//! (`harness.v0.session.*`), plus the append-only rollout log on object
//! storage ([`session::RolloutLog`]) recording the full turn-by-turn
//! history. The [`agent_loop`] is the core cycle — model, tool calls,
//! gated execution, observations, until the model answers.
//!
//! The daemon binary serves the five-route session API ([`http`]) behind
//! the platform guard ([`guard`], the consumer-side twin of iam's own
//! guard) and publishes the OpenAPI contract ([`openapi`]) every route's
//! action/resource declaration rides on — the same wire format the IAM
//! policy generator and guard consume.
//!
//! # The routes (v0, unstable)
//!
//! | Method  | Path                          | Operation       | Action                    |
//! |---------|-------------------------------|-----------------|---------------------------|
//! | `POST`  | `/v0/sessions`                | `create_session`| `harness.sessions.create` |
//! | `GET`   | `/v0/sessions/{id}`           | `read_session`  | `harness.sessions.read`   |
//! | `POST`  | `/v0/sessions/{id}/messages`  | `send_message`  | `harness.sessions.message`|
//! | `POST`  | `/v0/sessions/{id}/stop`      | `stop_turn`     | `harness.sessions.stop`   |
//! | `GET`   | `/v0/sessions/{id}/events`    | `stream_events` | `harness.sessions.events` |
//!
//! # Quickstart
//!
//! ```text
//! aioverload-harness --config harness.toml
//! ```
//!
//! Every route requires a platform token from the iam service; see the
//! [`guard`] module for the wiring — the delegation-chain verification
//! and the session-ownership resolver, both adopted from the org
//! reference pattern (ADR-0012), like the accepted launcher and sandbox.

#![deny(missing_docs)]

pub mod agent_loop;
pub mod commands;
pub mod context;
pub mod guard;
pub mod http;
pub mod openapi;
pub mod ops;
pub mod permissions;
pub mod providers;
pub mod session;
pub mod tools;

use serde::{Deserialize, Serialize};

use crate::tools::ToolSpec;

/// Where the daemon serves the session API.
pub const DEFAULT_BIND: &str = "127.0.0.1:8910";
/// Default iam read connect timeout, in milliseconds (two seconds).
pub const DEFAULT_IAM_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// Default iam read timeout, in milliseconds (five seconds).
pub const DEFAULT_IAM_TIMEOUT_MS: u64 = 5_000;
/// Default bound on one turn's model round-trips; a turn that exceeds it
/// ends with an error event instead of looping forever.
pub const DEFAULT_MAX_TURN_STEPS: u32 = 32;
/// Default context budget, in estimated tokens; older history is
/// truncated when the session grows past it.
pub const DEFAULT_MAX_CONTEXT_TOKENS: usize = 32_000;
/// Default wall-clock bound on one MCP tool call, in seconds. A call
/// that answers neither within the bound nor before a stop request is
/// abandoned in flight — the harness stops waiting; the external server
/// is not killed and may still be processing the request.
pub const DEFAULT_MCP_TIMEOUT_SECS: u64 = 60;
/// Default bounded wait for one sandbox command's reply over the NATS
/// face, in seconds — generous, because a real command may run long.
pub const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 120;
/// Default per-session event count quota (ADR-0027 §6).
pub const DEFAULT_MAX_EVENTS_PER_STREAM: i64 = 50_000;
/// Default per-event payload quota, in bytes (256 KiB, ADR-0027 §6).
pub const DEFAULT_MAX_EVENT_PAYLOAD_BYTES: i64 = 262_144;
/// Default per-session total payload quota, in bytes (256 MiB, ADR-0027 §6).
pub const DEFAULT_MAX_STREAM_BYTES: i64 = 268_435_456;

/// The daemon's full configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Where the daemon serves the session API.
    #[serde(default)]
    pub http: HttpConfig,
    /// The session store.
    #[serde(default)]
    pub db: DbConfig,
    /// The event backbone: session events and the guard's audit trail.
    #[serde(default)]
    pub events: EventsConfig,
    /// The guard settings: the iam API and the token public key.
    #[serde(default)]
    pub guard: GuardConfig,
    /// The S3-compatible object store for the rollout session logs.
    #[serde(default)]
    pub s3: aioverload_shared::objects::ObjectStorageConfig,
    /// The sessions' runtime knobs.
    #[serde(default)]
    pub sessions: SessionsConfig,
    /// The per-session event quotas (ADR-0027 §6).
    #[serde(default)]
    pub events_quota: EventsQuotaConfig,
    /// Tool catalog entries layered on top of the committed built-ins
    /// (merged by name).
    #[serde(default)]
    pub catalogs: CatalogConfig,
    /// External MCP servers and the local tool backends' knobs.
    #[serde(default)]
    pub tools: ToolsConfig,
}

/// Where the daemon serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Bind address, `IP:PORT`.
    #[serde(default = "default_bind")]
    pub bind: String,
}

/// Field default: [`DEFAULT_BIND`].
fn default_bind() -> String {
    DEFAULT_BIND.to_string()
}

/// The struct default matches the serde field defaults — see
/// [`GuardConfig`]'s note on why the derive would lie.
impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            bind: DEFAULT_BIND.to_string(),
        }
    }
}

/// The session store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// The Postgres URL, e.g. `postgres://harness:harness@127.0.0.1:5432/harness`.
    #[serde(default)]
    pub url: String,
}

/// The event backbone configuration: the bus URL plus the optional static
/// authentication of the service's bus identity
/// (`nats_user`/`nats_password`, or `nats_credentials_file` — never both).
/// The one shared type in `aioverload-events` carries the credential
/// validation and the secret redaction. The guard's audit trail travels on
/// the bus, so the URL stays required.
pub use aioverload_events::bus::BusConfig as EventsConfig;

/// The guard settings — the sandbox's shape, mirrored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    #[serde(default)]
    pub iam_url: String,
    /// The platform's public token key (base64 Ed25519), published by iam;
    /// the signing secret never leaves iam.
    #[serde(default)]
    pub token_public_key: String,
    /// Connect timeout for every iam read, in milliseconds.
    #[serde(default = "default_iam_connect_timeout_ms")]
    pub iam_connect_timeout_ms: u64,
    /// Total timeout for every iam read, in milliseconds.
    #[serde(default = "default_iam_timeout_ms")]
    pub iam_timeout_ms: u64,
}

/// Field default: [`DEFAULT_IAM_CONNECT_TIMEOUT_MS`].
fn default_iam_connect_timeout_ms() -> u64 {
    DEFAULT_IAM_CONNECT_TIMEOUT_MS
}

/// Field default: [`DEFAULT_IAM_TIMEOUT_MS`].
fn default_iam_timeout_ms() -> u64 {
    DEFAULT_IAM_TIMEOUT_MS
}

/// The struct default matches the serde field defaults: the timeouts are
/// the documented two and five seconds, not the derive's zero. An entirely
/// absent `[guard]` section deserializes through this `Default` (a partial
/// one through the field attributes above), so a plain `#[derive(Default)]`
/// would silently disarm the fail-fast iam reads.
impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            iam_url: String::new(),
            token_public_key: String::new(),
            iam_connect_timeout_ms: DEFAULT_IAM_CONNECT_TIMEOUT_MS,
            iam_timeout_ms: DEFAULT_IAM_TIMEOUT_MS,
        }
    }
}

/// The sessions' runtime knobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    /// The maximum number of model round-trips one turn may take; a turn
    /// that exceeds it ends with an error event.
    #[serde(default = "default_max_turn_steps")]
    pub max_turn_steps: u32,
    /// The context budget in estimated tokens; older history is truncated
    /// when a session grows past it.
    #[serde(default = "default_max_context_tokens")]
    pub max_context_tokens: usize,
    /// The ephemeral option of ADR-0011: no rollout session log is written
    /// to object storage (the event stream and the store still work).
    #[serde(default)]
    pub ephemeral: bool,
}

/// Field default: [`DEFAULT_MAX_TURN_STEPS`].
fn default_max_turn_steps() -> u32 {
    DEFAULT_MAX_TURN_STEPS
}

/// Field default: [`DEFAULT_MAX_CONTEXT_TOKENS`].
fn default_max_context_tokens() -> usize {
    DEFAULT_MAX_CONTEXT_TOKENS
}

/// The struct default matches the serde field defaults — see
/// [`GuardConfig`]'s note on why the derive would lie.
impl Default for SessionsConfig {
    fn default() -> Self {
        SessionsConfig {
            max_turn_steps: DEFAULT_MAX_TURN_STEPS,
            max_context_tokens: DEFAULT_MAX_CONTEXT_TOKENS,
            ephemeral: false,
        }
    }
}

/// The per-session event quotas of ADR-0027 §6: the append rides the
/// session row's counters, so a runaway loop can never grow
/// `session_events` without bound — the refusal aborts the turn with an
/// explicit error, never a silent drop. The terminal kinds `error` and
/// `exit` are exempt from the count/byte limits (the session must always
/// be able to record its own ending) but stay payload-capped, and the
/// exemption is writable only from the turn's terminal path, so the
/// overshoot is bounded by the command journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsQuotaConfig {
    /// The maximum number of events one session may record.
    #[serde(default = "default_max_events_per_stream")]
    pub max_events_per_stream: i64,
    /// The maximum payload of one event, in bytes.
    #[serde(default = "default_max_event_payload_bytes")]
    pub max_event_payload_bytes: i64,
    /// The maximum total payload bytes one session may record.
    #[serde(default = "default_max_stream_bytes")]
    pub max_stream_bytes: i64,
}

/// Field default: [`DEFAULT_MAX_EVENTS_PER_STREAM`].
fn default_max_events_per_stream() -> i64 {
    DEFAULT_MAX_EVENTS_PER_STREAM
}

/// Field default: [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`].
fn default_max_event_payload_bytes() -> i64 {
    DEFAULT_MAX_EVENT_PAYLOAD_BYTES
}

/// Field default: [`DEFAULT_MAX_STREAM_BYTES`].
fn default_max_stream_bytes() -> i64 {
    DEFAULT_MAX_STREAM_BYTES
}

/// The struct default matches the serde field defaults — see
/// [`GuardConfig`]'s note on why the derive would lie.
impl Default for EventsQuotaConfig {
    fn default() -> Self {
        EventsQuotaConfig {
            max_events_per_stream: DEFAULT_MAX_EVENTS_PER_STREAM,
            max_event_payload_bytes: DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
        }
    }
}

/// Catalog entries layered on top of the committed built-ins.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    /// Tool entries (or overrides of built-ins, merged by name). Every
    /// entry declares its Cedar contract; a tool without a policy in the
    /// assembled set denies, fail-closed.
    #[serde(default)]
    pub tools: Vec<ToolSpec>,
    /// Model profiles (or overrides of committed profiles, merged by
    /// id). A session names a profile; adding a backend is a config
    /// entry, never a code change.
    #[serde(default)]
    pub models: Vec<crate::providers::ModelProfile>,
}

/// The built-in tool backends' and MCP servers' configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    /// External MCP servers, connected over stdio at daemon start; only
    /// the tools their entries declare become callable, each through its
    /// declared Cedar action.
    #[serde(default)]
    pub mcp_servers: Vec<crate::tools::mcp::McpServerConfig>,
    /// Wall-clock bound on one MCP tool call, in seconds. A call that
    /// answers neither within the bound nor before a stop request is
    /// abandoned in flight — the harness stops waiting; the external
    /// server is not killed and may still be processing the request.
    #[serde(default = "default_mcp_timeout_secs")]
    pub mcp_timeout_secs: u64,
    /// How the built-in `exec`/`read_file`/`write_file` tools reach the
    /// sandbox: `nats` (the default — the sandbox's durable command face
    /// over the daemon's own bus, the caller's bearer minting the command
    /// proofs), `http` (the documented alternative — the sandbox's HTTP
    /// API at `sandbox_url`), or `none` (the tools refuse honestly; a
    /// catalog without them needs no sandbox at all).
    #[serde(default)]
    pub sandbox_transport: SandboxTransport,
    /// The hosting app's sandbox HTTP base URL, e.g. `http://127.0.0.1:8960` —
    /// required when `sandbox_transport = "http"`, unused otherwise.
    #[serde(default)]
    pub sandbox_url: Option<String>,
    /// The bounded wait for one sandbox command's reply over the NATS
    /// face, in seconds — generous, because a real command may run long;
    /// an elapsed wait is an honest error (the command may still complete,
    /// and redelivering its envelope replays the recorded reply).
    #[serde(default = "default_sandbox_timeout_secs")]
    pub sandbox_timeout_secs: u64,
}

/// How the built-in sandbox tools reach the sandbox daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTransport {
    /// The sandbox's NATS command face over the daemon's bus (the
    /// primary, ADR-0013).
    #[default]
    Nats,
    /// The sandbox's HTTP API (the documented alternative).
    Http,
    /// No sandbox: the sandbox tools refuse honestly.
    None,
}

/// Field default: [`DEFAULT_MCP_TIMEOUT_SECS`].
fn default_mcp_timeout_secs() -> u64 {
    DEFAULT_MCP_TIMEOUT_SECS
}

/// Field default: [`DEFAULT_SANDBOX_TIMEOUT_SECS`].
fn default_sandbox_timeout_secs() -> u64 {
    DEFAULT_SANDBOX_TIMEOUT_SECS
}

/// The struct default matches the serde field defaults — see
/// [`GuardConfig`]'s note on why the derive would lie.
impl Default for ToolsConfig {
    fn default() -> Self {
        ToolsConfig {
            mcp_servers: Vec::new(),
            mcp_timeout_secs: DEFAULT_MCP_TIMEOUT_SECS,
            sandbox_transport: SandboxTransport::default(),
            sandbox_url: None,
            sandbox_timeout_secs: DEFAULT_SANDBOX_TIMEOUT_SECS,
        }
    }
}

impl HarnessConfig {
    /// Loads the daemon configuration the shared way: defaults <- config
    /// file (`--config`, `.toml` or `.json`) <- `HARNESS_` env vars <-
    /// `--set` overrides.
    ///
    /// # Errors
    ///
    /// Returns an error when a config file is missing or malformed, or
    /// an override targets a key this struct does not have.
    pub fn load(
        file: Option<&std::path::Path>,
        overrides: &[(String, String)],
    ) -> aioverload_shared::SharedResult<Self> {
        aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
            file,
            env_prefix: "HARNESS_",
            overrides,
        })
    }

    /// Validates the assembled configuration. The store, the guard and
    /// the audit bus are not optional; the rollout log is, when the
    /// session log is configured ephemeral.
    ///
    /// # Errors
    ///
    /// Returns one clear error naming the missing piece.
    pub fn validate(&self) -> aioverload_shared::SharedResult<()> {
        if self.db.url.trim().is_empty() {
            return Err("db.url is required: sessions and their history live in Postgres".into());
        }
        if self.events.nats_url.is_none() {
            return Err(
                "events.nats_url is required: the guard's audit trail travels on the event bus, and an allow that cannot be audited is withdrawn"
                    .into(),
            );
        }
        self.events.validate()?;
        if self.guard.iam_url.trim().is_empty() {
            return Err(
                "guard.iam_url is required: fresh principals are read from the iam API".into(),
            );
        }
        if self.guard.token_public_key.trim().is_empty() {
            return Err(
                "guard.token_public_key is required: tokens are verified against iam's public key"
                    .into(),
            );
        }
        if !self.sessions.ephemeral {
            self.s3
                .client()
                .map_err(|e| format!("s3 is required for the rollout session log (or set sessions.ephemeral = true): {e}"))?;
        }
        if self.tools.sandbox_transport == SandboxTransport::Http
            && self
                .tools
                .sandbox_url
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(
                "tools.sandbox_url is required when tools.sandbox_transport = \"http\"".into(),
            );
        }
        // the event quotas bound the append-only stream (ADR-0027 §6): a
        // non-positive limit records nothing, ever — a misconfiguration,
        // refused here rather than discovered at the first turn
        if self.events_quota.max_events_per_stream <= 0 {
            return Err("events_quota.max_events_per_stream must be positive".into());
        }
        if self.events_quota.max_event_payload_bytes <= 0 {
            return Err("events_quota.max_event_payload_bytes must be positive".into());
        }
        if self.events_quota.max_stream_bytes <= 0 {
            return Err("events_quota.max_stream_bytes must be positive".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard's defaults mirror the sandbox's: two and five seconds.
    #[test]
    fn guard_timeouts_default_like_the_sandbox() {
        let config = HarnessConfig::default();
        assert_eq!(config.guard.iam_connect_timeout_ms, 2_000);
        assert_eq!(config.guard.iam_timeout_ms, 5_000);
        assert_eq!(config.http.bind, DEFAULT_BIND);
        assert_eq!(config.sessions.max_turn_steps, 32);
        assert_eq!(config.sessions.max_context_tokens, 32_000);
        // the ADR-0027 §6 quota defaults
        assert_eq!(config.events_quota.max_events_per_stream, 50_000);
        assert_eq!(config.events_quota.max_event_payload_bytes, 262_144);
        assert_eq!(config.events_quota.max_stream_bytes, 268_435_456);
        assert_eq!(config.tools.mcp_timeout_secs, DEFAULT_MCP_TIMEOUT_SECS);
        assert!(
            config.tools.sandbox_url.is_none(),
            "no sandbox daemon is configured by default"
        );
        assert!(
            !config.sessions.ephemeral,
            "the rollout log is on by default"
        );
    }

    /// Validation names the first missing piece: the store, then the bus,
    /// then iam, then the token key, then object storage.
    #[test]
    fn validation_names_the_missing_pieces_in_order() {
        let mut config = HarnessConfig::default();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("db.url"), "{err}");

        config.db.url = "postgres://localhost/h".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("events.nats_url"), "{err}");

        config.events.nats_url = Some("nats://127.0.0.1:4222".into());
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("guard.iam_url"), "{err}");

        config.guard.iam_url = "http://127.0.0.1:8080".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("guard.token_public_key"), "{err}");

        config.guard.token_public_key = "a-key".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("s3"),
            "the rollout log needs the object store: {err}"
        );
        assert!(
            err.contains("sessions.ephemeral"),
            "the error names the escape hatch: {err}"
        );

        // the ephemeral option lifts the object-store requirement
        config.sessions.ephemeral = true;
        config
            .validate()
            .expect("the ephemeral option is valid without s3");
    }

    /// Configured model profiles load like the tool entries: a new
    /// backend is a config entry, never a code change.
    #[test]
    fn model_profiles_load_from_the_config() -> aioverload_shared::SharedResult<()> {
        let dir = std::env::temp_dir().join(format!("harness-models-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("harness.toml");
        std::fs::write(
            &file,
            "[[catalogs.models]]\n\
             id = \"internal-gateway\"\n\
             description = \"an internal gateway\"\n\
             reference_prefix = \"openai\"\n\
             api_key_env = \"INTERNAL_GATEWAY_KEY\"\n\
             base_url = \"http://gateway.internal/v1\"\n",
        )?;
        let loaded = HarnessConfig::load(Some(&file), &[])?;
        assert_eq!(loaded.catalogs.models.len(), 1);
        let profile = &loaded.catalogs.models[0];
        assert_eq!(profile.id, "internal-gateway");
        assert_eq!(profile.reference_prefix, "openai");
        assert_eq!(profile.api_key_env.as_deref(), Some("INTERNAL_GATEWAY_KEY"));
        assert!(!profile.base_url_required, "unset means not required");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// The layered load works: file <- env <- overrides, the shared way.
    #[test]
    fn the_config_loads_layered() -> aioverload_shared::SharedResult<()> {
        let dir = std::env::temp_dir().join(format!("harness-cfg-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("harness.toml");
        std::fs::write(
            &file,
            "[db]\nurl = \"postgres://file/h\"\n[events]\nnats_url = \"nats://file:4222\"\n",
        )?;
        let env = vec![("HARNESS_GUARD__IAM_URL", "http://env:8080")];
        let loaded = aioverload_shared::config::load_with_env::<HarnessConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: Some(&file),
                env_prefix: "HARNESS_",
                overrides: &[("db.url".to_string(), "postgres://override/h".to_string())],
            },
            env,
        )?;
        assert_eq!(loaded.db.url, "postgres://override/h");
        assert_eq!(loaded.events.nats_url.as_deref(), Some("nats://file:4222"));
        assert_eq!(loaded.guard.iam_url, "http://env:8080");
        // the rest of the partial [guard] keeps the serde field defaults
        assert_eq!(
            loaded.guard.iam_connect_timeout_ms,
            DEFAULT_IAM_CONNECT_TIMEOUT_MS
        );
        assert_eq!(loaded.guard.iam_timeout_ms, DEFAULT_IAM_TIMEOUT_MS);
        // entirely absent sections deserialize through the matching Defaults
        assert_eq!(loaded.sessions.max_turn_steps, DEFAULT_MAX_TURN_STEPS);
        assert_eq!(loaded.tools.mcp_timeout_secs, DEFAULT_MCP_TIMEOUT_SECS);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// The static NATS identity loads through the env layer, validates as a
    /// pair and never renders — the shared `BusConfig` path.
    #[test]
    fn the_nats_identity_loads_validates_and_never_renders() -> aioverload_shared::SharedResult<()>
    {
        let config = aioverload_shared::config::load_with_env::<HarnessConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "HARNESS_",
                overrides: &[],
            },
            [
                ("HARNESS_EVENTS__NATS_URL", "nats://127.0.0.1:4222"),
                ("HARNESS_EVENTS__NATS_USER", "harness"),
                ("HARNESS_EVENTS__NATS_PASSWORD", "sentinel-nats-secret"),
            ],
        )?;
        let options = config.events.bus_options("harness-service")?;
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some("harness-service"));
        assert_eq!(options.username.as_deref(), Some("harness"));
        assert_eq!(options.password.as_deref(), Some("sentinel-nats-secret"));
        let debug = format!("{:?}", config.events);
        assert!(!debug.contains("sentinel-nats-secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        // defaults unchanged: no authentication
        let config = HarnessConfig::default();
        assert_eq!(config.events.nats_user, None);
        assert_eq!(config.events.nats_password, None);
        assert_eq!(config.events.nats_credentials_file, None);

        // an incomplete pair is refused at config validation, before any
        // connection
        let config = aioverload_shared::config::load_with_env::<HarnessConfig, _, _, _>(
            aioverload_shared::config::ConfigRequest {
                file: None,
                env_prefix: "HARNESS_",
                overrides: &[],
            },
            [("HARNESS_EVENTS__NATS_USER", "harness")],
        )?;
        let error = config.events.validate().unwrap_err().to_string();
        assert!(error.contains("without a password"), "{error}");
        Ok(())
    }
}
