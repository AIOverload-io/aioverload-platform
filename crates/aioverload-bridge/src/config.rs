//! The bridge configuration: env-driven, redacted, fail-fast (ADR-0019).
//!
//! The backend injects everything at composition time — the deployment id,
//! the immutable owner id, the shape, the shape's coordinates (the agent
//! alias for D1; the session id, the delegation id and the deployment API
//! key for D2), the iam URL, the NATS URL and the platform token public
//! key. Nothing here is ever read from a payload: the owner gate resolves
//! `owner_id` from this config at every decision, which is what makes the
//! config the ownership source of truth for the slice.
//!
//! Loading and validation stay fail-fast; the boot *dials* are not — the
//! bridge may start before its bus networking is wired, so the initial NATS
//! connection and the initial iam exchange ride the bounded boot retry
//! (`BRIDGE_BOOT_RETRIES`, `BRIDGE_BOOT_RETRY_DELAY_MS`), on by default.
//!
//! Secrets are held in [`Secret`] wrappers: the API key and any credential
//! embedded in the NATS URL never appear in `Debug` output, logs, events or
//! artifacts. The API key lives in memory only — the bridge never writes it
//! anywhere.

use std::fmt;
use std::time::Duration;

use aioverload_shared::SharedResult;
use uuid::Uuid;

/// The default listen address of the D1 agent-facing listener.
pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:9000";
/// The default agent alias a D1 composition expects in the `hello` frame.
pub const DEFAULT_AGENT_ALIAS: &str = "agent";
/// The default JetStream stream carrying the durable commands (WorkQueue
/// retention, shared by every deployment).
pub const DEFAULT_STREAM: &str = "BRIDGE_CMD";
/// The default JetStream stream carrying the emitted events (limits
/// retention, shared by every deployment).
pub const DEFAULT_EVT_STREAM: &str = "BRIDGE_EVT";
/// The default bounded wait for a relayed command's answer, milliseconds.
pub const DEFAULT_REPLY_TIMEOUT_MS: u64 = 30_000;
/// The default connect timeout for iam API calls, milliseconds.
pub const DEFAULT_IAM_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// The default total timeout for iam API calls, milliseconds.
pub const DEFAULT_IAM_TIMEOUT_MS: u64 = 5_000;
/// The default number of boot retries for the initial NATS connection and
/// the initial iam exchange — on by default, so a bridge composed before
/// its bus networking is wired waits instead of dying (ADR-0020's named
/// follow-up).
pub const DEFAULT_BOOT_RETRIES: u32 = 30;
/// The default delay between boot retries, milliseconds.
pub const DEFAULT_BOOT_RETRY_DELAY_MS: u64 = 1_000;

/// A secret string: the value is never printed. `Debug` and `Display` show
/// `***`; the value is reachable only through [`Secret::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// The wrapped value — the only way to read it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// The deployment shape (ADR-0019 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// D1 — external containerized agent: the agent dials the bridge on the
    /// environment network; the bridge relays frames.
    D1,
    /// D2 — own harness: the bridge relays between the bridge subjects and
    /// the harness session face on the platform bus.
    D2,
}

impl Shape {
    /// The config spelling of the shape.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Shape::D1 => "d1",
            Shape::D2 => "d2",
        }
    }
}

/// The bridge configuration; see the [module documentation](self).
#[derive(Clone)]
pub struct BridgeConfig {
    /// The deployment this bridge serves (uuidv7, from the composition).
    pub deployment_id: Uuid,
    /// The deployment owner — immutable, injected at composition from the
    /// launcher's verified run ownership, never from a payload.
    pub owner_id: Uuid,
    /// The deployment shape.
    pub shape: Shape,
    /// D1: the agent alias the `hello` frame must present.
    pub agent_alias: String,
    /// D1: the address the agent-facing listener binds.
    pub listen_addr: String,
    /// D2: the harness session this deployment relays to.
    pub session_id: Option<Uuid>,
    /// D2: the `X→D` delegation the chained exchange names.
    pub delegation_id: Option<Uuid>,
    /// D2: the deployment principal's API key — the root renewal credential.
    /// Injected at composition, held in memory only, never logged.
    pub api_key: Option<Secret>,
    /// The iam API base URL.
    pub iam_url: String,
    /// The NATS URL; may embed a user/password — redacted from `Debug`.
    pub nats_url: Secret,
    /// The NATS user for user/password authentication, set together with
    /// `nats_password` — the explicit path, because async-nats ignores
    /// `user:password` URL userinfo. The legacy/dev alternative to the
    /// per-deployment JWT (ADR-0021): kept for stacks without an operator.
    pub nats_user: Option<String>,
    /// The NATS password, paired with `nats_user`. Memory only, redacted
    /// from `Debug`.
    pub nats_password: Option<Secret>,
    /// The deployment's account-signed user JWT (ADR-0021), injected at
    /// composition — the production bus credential. Memory only, redacted
    /// from `Debug`; the renewal loop swaps fresh JWTs into the shared
    /// in-memory credential, never onto disk.
    pub nats_jwt: Option<Secret>,
    /// The stable user nkey seed paired with `nats_jwt`: signs the server
    /// nonce at every connect and the possession proof at every renewal.
    /// Memory only, redacted from `Debug`.
    pub nats_seed: Option<Secret>,
    /// When `nats_jwt` expires — the renewal schedule is derived from it
    /// (renew at half-life). Required with the JWT.
    pub nats_jwt_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The platform token public key (base64) the guard verifies proofs
    /// with.
    pub token_public_key: String,
    /// The JetStream stream carrying the durable commands.
    pub stream: String,
    /// The JetStream stream carrying the emitted events.
    pub evt_stream: String,
    /// The durable consumer name this bridge pulls commands with — unique
    /// per deployment on the shared stream.
    pub durable: String,
    /// Whether the bridge ensures the streams exist at boot. `false` when
    /// the platform pre-provisions them (the test-rendered ACL deployments,
    /// where the bridge's credential may not create streams).
    pub ensure_streams: bool,
    /// The bounded wait for a relayed command's answer.
    pub reply_timeout: Duration,
    /// The connect timeout for iam API calls.
    pub iam_connect_timeout: Duration,
    /// The total timeout for iam API calls.
    pub iam_timeout: Duration,
    /// Boot retries for the initial NATS connection and the initial iam
    /// exchange (0 = fail-fast dials). On by default: the launcher
    /// deployment scenario composes the bridge before its bus networking is
    /// wired, and the bridge must wait, not die. Worst-case boot wait per
    /// dial: `boot_retries × (boot_retry_delay + one attempt)` — under
    /// three and a half minutes with the defaults (30 × (1 s + the 5 s iam
    /// timeout)).
    pub boot_retries: u32,
    /// The delay between boot retries.
    pub boot_retry_delay: Duration,
}

impl fmt::Debug for BridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeConfig")
            .field("deployment_id", &self.deployment_id)
            .field("owner_id", &self.owner_id)
            .field("shape", &self.shape)
            .field("agent_alias", &self.agent_alias)
            .field("listen_addr", &self.listen_addr)
            .field("session_id", &self.session_id)
            .field("delegation_id", &self.delegation_id)
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .field("iam_url", &self.iam_url)
            .field("nats_url", &redact_nats_url(self.nats_url.expose()))
            .field("nats_user", &self.nats_user)
            .field("nats_password", &self.nats_password.as_ref().map(|_| "***"))
            .field("nats_jwt", &self.nats_jwt.as_ref().map(|_| "***"))
            .field("nats_seed", &self.nats_seed.as_ref().map(|_| "***"))
            .field("nats_jwt_expires_at", &self.nats_jwt_expires_at)
            .field("token_public_key", &self.token_public_key)
            .field("stream", &self.stream)
            .field("evt_stream", &self.evt_stream)
            .field("durable", &self.durable)
            .field("ensure_streams", &self.ensure_streams)
            .field("reply_timeout", &self.reply_timeout)
            .field("iam_connect_timeout", &self.iam_connect_timeout)
            .field("iam_timeout", &self.iam_timeout)
            .field("boot_retries", &self.boot_retries)
            .field("boot_retry_delay", &self.boot_retry_delay)
            .finish()
    }
}

/// Redacts the userinfo of a NATS URL for display: `nats://user:pass@host`
/// prints as `nats://user:***@host`.
#[must_use]
pub fn redact_nats_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let Some((userinfo, host)) = rest.rsplit_once('@') else {
        return url.to_string();
    };
    match userinfo.split_once(':') {
        Some((user, _password)) => format!("{scheme}://{user}:***@{host}"),
        None => format!("{scheme}://***@{host}"),
    }
}

impl BridgeConfig {
    /// Loads the configuration from the `BRIDGE_*` environment, validating
    /// it fail-fast.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first missing or invalid variable.
    pub fn from_env() -> SharedResult<Self> {
        let required = |name: &str| -> SharedResult<String> {
            std::env::var(name)
                .map_err(|_| format!("the `{name}` environment variable is required").into())
        };
        let optional = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let uuid_var = |name: &str| -> SharedResult<Uuid> {
            required(name)?
                .parse()
                .map_err(|e| format!("the `{name}` environment variable is not a uuid: {e}").into())
        };
        let shape = match required("BRIDGE_SHAPE")?.as_str() {
            "d1" => Shape::D1,
            "d2" => Shape::D2,
            other => {
                return Err(format!(
                    "the `BRIDGE_SHAPE` environment variable must be `d1` or `d2`, got `{other}`"
                )
                .into());
            }
        };
        let deployment_id = uuid_var("BRIDGE_DEPLOYMENT_ID")?;
        let millis = |name: &str, default: u64| -> SharedResult<Duration> {
            match optional(name) {
                None => Ok(Duration::from_millis(default)),
                Some(value) => value
                    .parse::<u64>()
                    .map(Duration::from_millis)
                    .map_err(|e| {
                        format!("the `{name}` environment variable is not milliseconds: {e}").into()
                    }),
            }
        };
        let config = BridgeConfig {
            deployment_id,
            owner_id: uuid_var("BRIDGE_OWNER_ID")?,
            shape,
            agent_alias: optional("BRIDGE_AGENT_ALIAS")
                .unwrap_or_else(|| DEFAULT_AGENT_ALIAS.to_string()),
            listen_addr: optional("BRIDGE_LISTEN_ADDR")
                .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_string()),
            session_id: optional("BRIDGE_SESSION_ID")
                .map(|value| {
                    value.parse().map_err(|e| {
                        format!("the `BRIDGE_SESSION_ID` environment variable is not a uuid: {e}")
                    })
                })
                .transpose()?,
            delegation_id: optional("BRIDGE_DELEGATION_ID")
                .map(|value| {
                    value.parse().map_err(|e| {
                        format!(
                            "the `BRIDGE_DELEGATION_ID` environment variable is not a uuid: {e}"
                        )
                    })
                })
                .transpose()?,
            api_key: optional("BRIDGE_API_KEY").map(Secret::new),
            iam_url: required("BRIDGE_IAM_URL")?,
            nats_url: Secret::new(required("BRIDGE_NATS_URL")?),
            nats_user: optional("BRIDGE_NATS_USER"),
            nats_password: optional("BRIDGE_NATS_PASSWORD").map(Secret::new),
            nats_jwt: optional("BRIDGE_NATS_JWT").map(Secret::new),
            nats_seed: optional("BRIDGE_NATS_SEED").map(Secret::new),
            nats_jwt_expires_at: optional("BRIDGE_NATS_JWT_EXPIRES_AT")
                .map(|value| {
                    value.parse::<chrono::DateTime<chrono::Utc>>().map_err(|e| {
                        format!(
                            "the `BRIDGE_NATS_JWT_EXPIRES_AT` environment variable is not an RFC 3339 timestamp: {e}"
                        )
                    })
                })
                .transpose()?,
            token_public_key: required("BRIDGE_TOKEN_PUBLIC_KEY")?,
            stream: optional("BRIDGE_STREAM").unwrap_or_else(|| DEFAULT_STREAM.to_string()),
            evt_stream: optional("BRIDGE_EVT_STREAM")
                .unwrap_or_else(|| DEFAULT_EVT_STREAM.to_string()),
            durable: optional("BRIDGE_DURABLE")
                .unwrap_or_else(|| format!("bridge-cmd-{deployment_id}")),
            ensure_streams: optional("BRIDGE_ENSURE_STREAMS")
                .map(|value| value != "false" && value != "0")
                .unwrap_or(true),
            reply_timeout: millis("BRIDGE_REPLY_TIMEOUT_MS", DEFAULT_REPLY_TIMEOUT_MS)?,
            iam_connect_timeout: millis(
                "BRIDGE_IAM_CONNECT_TIMEOUT_MS",
                DEFAULT_IAM_CONNECT_TIMEOUT_MS,
            )?,
            iam_timeout: millis("BRIDGE_IAM_TIMEOUT_MS", DEFAULT_IAM_TIMEOUT_MS)?,
            boot_retries: match optional("BRIDGE_BOOT_RETRIES") {
                None => DEFAULT_BOOT_RETRIES,
                Some(value) => value.parse::<u32>().map_err(|e| {
                    format!("the `BRIDGE_BOOT_RETRIES` environment variable is not a count: {e}")
                })?,
            },
            boot_retry_delay: millis("BRIDGE_BOOT_RETRY_DELAY_MS", DEFAULT_BOOT_RETRY_DELAY_MS)?,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates the shape's coordinates: D2 needs the session id, the
    /// delegation id and the API key; D1 must not carry them (a composition
    /// mistake, surfaced fail-fast).
    ///
    /// # Errors
    ///
    /// Returns an error naming the first inconsistency.
    pub fn validate(&self) -> SharedResult<()> {
        match self.shape {
            Shape::D2 => {
                if self.session_id.is_none() {
                    return Err("a d2 bridge requires `BRIDGE_SESSION_ID`".into());
                }
                if self.delegation_id.is_none() {
                    return Err("a d2 bridge requires `BRIDGE_DELEGATION_ID`".into());
                }
                if self.api_key.is_none() {
                    return Err("a d2 bridge requires `BRIDGE_API_KEY`".into());
                }
            }
            Shape::D1 => {
                if self.session_id.is_some()
                    || self.delegation_id.is_some()
                    || self.api_key.is_some()
                {
                    return Err(
                        "a d1 bridge holds no iam credential: `BRIDGE_SESSION_ID`, `BRIDGE_DELEGATION_ID` and `BRIDGE_API_KEY` must not be set"
                            .into(),
                    );
                }
            }
        }
        if self.agent_alias.is_empty() {
            return Err("the agent alias must not be empty".into());
        }
        if self.nats_user.is_some() != self.nats_password.is_some() {
            return Err(
                "`BRIDGE_NATS_USER` and `BRIDGE_NATS_PASSWORD` must be set together".into(),
            );
        }
        // the per-deployment JWT credential (ADR-0021): JWT, seed and expiry
        // travel together, and the legacy static pair is the alternative,
        // never a companion
        let jwt_parts = [
            self.nats_jwt.is_some(),
            self.nats_seed.is_some(),
            self.nats_jwt_expires_at.is_some(),
        ];
        if jwt_parts.iter().any(|part| *part) && !jwt_parts.iter().all(|part| *part) {
            return Err(
                "`BRIDGE_NATS_JWT`, `BRIDGE_NATS_SEED` and `BRIDGE_NATS_JWT_EXPIRES_AT` must be set together"
                    .into(),
            );
        }
        if self.nats_jwt.is_some() && self.nats_user.is_some() {
            return Err(
                "the per-deployment JWT (`BRIDGE_NATS_JWT`) and the legacy static pair (`BRIDGE_NATS_USER`/`BRIDGE_NATS_PASSWORD`) are alternatives — set one, never both"
                    .into(),
            );
        }
        if self.boot_retries > 0 && self.boot_retry_delay.is_zero() {
            return Err(
                "a positive `BRIDGE_BOOT_RETRIES` needs a non-zero `BRIDGE_BOOT_RETRY_DELAY_MS`"
                    .into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    /// A D2 config, for the redaction tests.
    fn d2_config() -> BridgeConfig {
        BridgeConfig {
            deployment_id: Uuid::now_v7(),
            owner_id: Uuid::now_v7(),
            shape: Shape::D2,
            agent_alias: DEFAULT_AGENT_ALIAS.to_string(),
            listen_addr: DEFAULT_LISTEN_ADDR.to_string(),
            session_id: Some(Uuid::now_v7()),
            delegation_id: Some(Uuid::now_v7()),
            api_key: Some(Secret::new("aio_01933b7e_supersecret")),
            iam_url: "http://127.0.0.1:8080".to_string(),
            nats_url: Secret::new("nats://bridge-a:s3cr3t-password@nats:4222"),
            nats_user: Some("bridge-a".to_string()),
            nats_password: Some(Secret::new("s3cr3t-password")),
            nats_jwt: None,
            nats_seed: None,
            nats_jwt_expires_at: None,
            token_public_key: "cHVibGljLWtleQ==".to_string(),
            stream: DEFAULT_STREAM.to_string(),
            evt_stream: DEFAULT_EVT_STREAM.to_string(),
            durable: "bridge-cmd-test".to_string(),
            ensure_streams: true,
            reply_timeout: Duration::from_millis(DEFAULT_REPLY_TIMEOUT_MS),
            iam_connect_timeout: Duration::from_millis(DEFAULT_IAM_CONNECT_TIMEOUT_MS),
            iam_timeout: Duration::from_millis(DEFAULT_IAM_TIMEOUT_MS),
            boot_retries: DEFAULT_BOOT_RETRIES,
            boot_retry_delay: Duration::from_millis(DEFAULT_BOOT_RETRY_DELAY_MS),
        }
    }

    /// The Debug rendering never carries the API key or the NATS password.
    #[test]
    fn the_debug_rendering_redacts_every_secret() {
        let config = d2_config();
        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains("aio_01933b7e_supersecret"),
            "the API key leaks in Debug: {rendered}"
        );
        assert!(
            !rendered.contains("s3cr3t-password"),
            "the NATS password leaks in Debug: {rendered}"
        );
        assert!(rendered.contains("***"), "the redaction marker shows");
        assert!(
            rendered.contains("nats://bridge-a:***@nats:4222"),
            "the NATS URL keeps its non-secret shape: {rendered}"
        );
        // the secret itself is reachable only through expose()
        assert_eq!(
            config.api_key.as_ref().expect("the key is set").expose(),
            "aio_01933b7e_supersecret"
        );
    }

    /// The NATS URL redaction keeps every non-secret shape intact.
    #[test]
    fn nats_url_redaction_covers_every_shape() {
        assert_eq!(
            redact_nats_url("nats://user:pass@host:4222"),
            "nats://user:***@host:4222"
        );
        assert_eq!(redact_nats_url("nats://host:4222"), "nats://host:4222");
        assert_eq!(
            redact_nats_url("nats://token@host:4222"),
            "nats://***@host:4222"
        );
        assert_eq!(redact_nats_url("not-a-url"), "not-a-url");
    }

    /// D2 without its coordinates fails validation; D1 with an iam
    /// credential fails validation.
    #[test]
    fn the_shapes_coordinates_are_validated() {
        let mut config = d2_config();
        config.session_id = None;
        assert!(config.validate().is_err(), "d2 without a session id fails");
        let mut config = d2_config();
        config.delegation_id = None;
        assert!(
            config.validate().is_err(),
            "d2 without a delegation id fails"
        );
        let mut config = d2_config();
        config.api_key = None;
        assert!(config.validate().is_err(), "d2 without an api key fails");
        let mut config = d2_config();
        config.shape = Shape::D1;
        assert!(
            config.validate().is_err(),
            "d1 carrying an iam credential fails"
        );
        let mut config = d2_config();
        config.shape = Shape::D1;
        config.session_id = None;
        config.delegation_id = None;
        config.api_key = None;
        assert!(config.validate().is_ok(), "a clean d1 config validates");
    }

    /// The NATS user and password must be set together.
    #[test]
    fn the_nats_credential_pair_is_validated() {
        let mut config = d2_config();
        config.nats_password = None;
        assert!(
            config.validate().is_err(),
            "a user without a password fails"
        );
        let mut config = d2_config();
        config.nats_user = None;
        assert!(
            config.validate().is_err(),
            "a password without a user fails"
        );
        let mut config = d2_config();
        config.nats_user = None;
        config.nats_password = None;
        assert!(config.validate().is_ok(), "no credential at all is valid");
    }

    /// The per-deployment JWT credential (ADR-0021): JWT, seed and expiry
    /// travel together, and the legacy static pair is an alternative, never
    /// a companion.
    #[test]
    fn the_jwt_credential_is_validated() {
        let jwt_config = || {
            let mut config = d2_config();
            config.nats_user = None;
            config.nats_password = None;
            config.nats_jwt = Some(Secret::new("eyJhbGciOiJqd3QifQ.test.jwt"));
            config.nats_seed = Some(Secret::new("SUATESTSEED"));
            config.nats_jwt_expires_at = Some(Utc::now() + chrono::Duration::minutes(15));
            config
        };
        assert!(jwt_config().validate().is_ok(), "the full triple validates");

        let mut config = jwt_config();
        config.nats_seed = None;
        assert!(config.validate().is_err(), "a JWT without its seed fails");
        let mut config = jwt_config();
        config.nats_jwt_expires_at = None;
        assert!(
            config.validate().is_err(),
            "a JWT without its expiry fails — the renewal schedule needs it"
        );
        let mut config = jwt_config();
        config.nats_user = Some("bridge-a".to_string());
        config.nats_password = Some(Secret::new("s3cr3t-password"));
        assert!(
            config.validate().is_err(),
            "the JWT and the legacy pair are mutually exclusive"
        );
    }

    /// The JWT and the seed never appear in Debug output.
    #[test]
    fn the_jwt_credential_is_redacted() {
        let mut config = d2_config();
        config.nats_user = None;
        config.nats_password = None;
        config.nats_jwt = Some(Secret::new("eyJhbGciOiJqd3QifQ.test.jwt"));
        config.nats_seed = Some(Secret::new("SUATESTSEED"));
        config.nats_jwt_expires_at = Some(Utc::now() + chrono::Duration::minutes(15));
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("eyJhbGciOiJqd3QifQ"), "{rendered}");
        assert!(!rendered.contains("SUATESTSEED"), "{rendered}");
        assert!(
            rendered.contains("nats_jwt_expires_at"),
            "the expiry is no secret and stays visible: {rendered}"
        );
    }

    /// The normal configuration opts into the bounded boot retry: a bridge
    /// composed before its bus networking is wired waits instead of dying.
    #[test]
    fn the_boot_retry_is_on_by_default() {
        let config = d2_config();
        assert!(
            config.boot_retries > 0,
            "the default opts into the retry: {}",
            config.boot_retries
        );
        assert!(
            !config.boot_retry_delay.is_zero(),
            "the default delay is non-zero"
        );
        assert!(config.validate().is_ok(), "the defaults validate");
        let rendered = format!("{config:?}");
        assert!(
            rendered.contains("boot_retries: 30"),
            "the boot retry shows in Debug (it is no secret): {rendered}"
        );
    }

    /// A positive boot retry count with a zero delay is a spin loop against
    /// a dead server — rejected at validation.
    #[test]
    fn a_zero_boot_delay_with_retries_is_rejected() {
        let mut config = d2_config();
        config.boot_retry_delay = Duration::ZERO;
        assert!(
            config.validate().is_err(),
            "retries with a zero delay fail validation"
        );
        let mut config = d2_config();
        config.boot_retries = 0;
        config.boot_retry_delay = Duration::ZERO;
        assert!(
            config.validate().is_ok(),
            "zero retries is the fail-fast opt-out and needs no delay"
        );
    }
}
