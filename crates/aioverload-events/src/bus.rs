//! The NATS bus: the platform's single door to NATS.
//!
//! [`EventBus::connect`] is the only entry point to NATS in the platform. It accepts a
//! plain URL for local development and, through [`BusOptions`], everything a
//! production service needs — the nkeys credentials file that IAM issues per
//! principal, so subject-scoped credentials plug in without touching this crate, an
//! explicit user/password pair for servers with static credentials or an
//! `authorization` block (the async-nats client ignores `user:password` userinfo in
//! the URL, so the pair is a first-class option, validated at connect time and never
//! logged), and an in-memory [`AuthCredential`] for operator-mode (account JWT)
//! servers, whose material a renewal loop can swap at runtime so a client dropped at
//! JWT expiry recovers on reconnect without a rebuild or a file. Standalone services
//! declare the static half of this in their layered configuration through
//! [`BusConfig`], which validates the same credential rules and maps onto
//! [`BusOptions`] with the service's client name.
//!
//! Reconnects are handled by the client itself: it reconnects indefinitely with backoff
//! and re-establishes subscriptions, buffering publishes while disconnected. The
//! *initial* connection is fail-fast by default; a service that may boot before its
//! bus networking is wired opts into a bounded establishment retry through
//! [`BusOptions::with_initial_connect_retry`] — only the dial is retried, never the
//! credential or options validation, never an authentication or authorization
//! refusal, and never anything past a successful connect. URLs are printed redacted
//! (userinfo never reaches a log, an error or `Debug`). The bus adds the typed layer
//! on top:
//!
//! - [`EventBus::publish`] serializes an [`crate::events::EventEnvelope`] to JSON and
//!   publishes it on a validated [`crate::subject::Subject`].
//! - [`EventBus::subscribe`] returns a stream of envelopes parsed back into the
//!   consumer's payload type, each with the concrete subject it arrived on.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use async_nats as nats;
use futures::{Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::SharedResult;
use crate::events::EventEnvelope;
use crate::stream::JetStream;
use crate::subject::{Subject, SubjectFilter};

/// Default timeout for request-reply calls made through [`crate::rpc`].
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded retry policy for establishing the *initial* NATS connection.
///
/// Opt-in through [`BusOptions::with_initial_connect_retry`]; without it the connect
/// stays fail-fast. Only the establishment dial is retried — credential and options
/// validation errors are deterministic and fail at once, and once a connection exists
/// the client's own indefinite reconnect handling takes over. The policy is bounded
/// and the exhaustion error says so: async-nats' own `retry_on_initial_connect`
/// retries forever, which is exactly what a service boot ordering guarantee must not
/// do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialConnectRetry {
    /// Number of retries after the first failed attempt (0 = a single attempt).
    pub retries: u32,
    /// Delay between attempts, applied after every failed attempt. Must be non-zero
    /// when `retries` is positive, so a misconfigured boot cannot spin on a dead
    /// server.
    pub delay: Duration,
}

/// An in-memory NATS authentication credential for operator-mode (account JWT)
/// servers: the current user JWT plus the user nkey seed that signs the server
/// nonce.
///
/// The handle is cheap to clone and every clone shares the same slot: the
/// credential owner (for example a bridge renewal loop) swaps in a fresh JWT
/// with [`AuthCredential::update`] and every later connect attempt — the
/// async-nats auth callback runs on each one, reconnects included —
/// authenticates with the current material. A client dropped at JWT expiry
/// therefore recovers on its own once the slot holds a fresh JWT, with no
/// client rebuild and nothing written to disk. Neither the JWT nor the seed
/// ever appears in `Debug`, logs or errors.
#[derive(Clone)]
pub struct AuthCredential {
    material: Arc<RwLock<AuthMaterial>>,
}

struct AuthMaterial {
    jwt: String,
    seed: String,
}

impl AuthCredential {
    /// A credential holding the given user JWT and the user nkey seed that
    /// signs the server nonce.
    #[must_use]
    pub fn new(jwt: impl Into<String>, seed: impl Into<String>) -> Self {
        AuthCredential {
            material: Arc::new(RwLock::new(AuthMaterial {
                jwt: jwt.into(),
                seed: seed.into(),
            })),
        }
    }

    /// Replaces the in-memory material; the next connect attempt uses it.
    pub fn update(&self, jwt: impl Into<String>, seed: impl Into<String>) {
        let mut material = self.material.write().unwrap_or_else(|e| e.into_inner());
        material.jwt = jwt.into();
        material.seed = seed.into();
    }

    /// The current material, cloned out of the lock so no guard crosses an
    /// await point.
    fn current(&self) -> (String, String) {
        let material = self.material.read().unwrap_or_else(|e| e.into_inner());
        (material.jwt.clone(), material.seed.clone())
    }

    /// Builds the async-nats auth payload for one connect attempt: the current
    /// JWT plus the server nonce signed with the current seed.
    fn auth_for(&self, nonce: &[u8]) -> Result<nats::Auth, nats::AuthError> {
        let (jwt, seed) = self.current();
        let key_pair = nkeys::KeyPair::from_seed(&seed).map_err(nats::AuthError::new)?;
        let signature = key_pair.sign(nonce).map_err(nats::AuthError::new)?;
        let mut auth = nats::Auth::new();
        auth.jwt = Some(jwt);
        auth.signature = Some(signature);
        Ok(auth)
    }
}

impl std::fmt::Debug for AuthCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthCredential { jwt: <redacted>, seed: <redacted> }")
    }
}

/// Options for connecting the bus to NATS.
///
/// Built from a URL with [`BusOptions::new`], then refined with the `with_*` methods:
///
/// ```
/// # use aioverload_events::bus::BusOptions;
/// let options = BusOptions::new("nats://cluster.internal:4222")
///     .with_name("sandbox-service")
///     .with_credentials_file("/run/secrets/nats.creds")
///     .with_request_timeout(std::time::Duration::from_secs(2));
/// assert_eq!(options.url, "nats://cluster.internal:4222");
/// ```
#[derive(Clone)]
pub struct BusOptions {
    /// NATS server URL, e.g. `nats://127.0.0.1:4222`.
    pub url: String,
    /// Path to an nkeys credentials file (`.creds`, an account JWT plus its signing
    /// seed). IAM issues these per principal with a scoped subject allow-list; the
    /// server then enforces what the principal may publish and subscribe to.
    pub credentials_file: Option<PathBuf>,
    /// Username for user/password authentication, set together with `password`
    /// through [`BusOptions::with_user_and_password`]. Mutually exclusive with
    /// `credentials_file`; connect-time validation rejects ambiguous combinations.
    pub username: Option<String>,
    /// Password for user/password authentication. Never logged: [`Debug`] prints
    /// `<redacted>` and connect errors never echo it.
    ///
    /// [`Debug`]: std::fmt::Debug
    pub password: Option<String>,
    /// In-memory user JWT credential for operator-mode servers, set through
    /// [`BusOptions::with_auth_credential`]. Off by default; mutually exclusive
    /// with `credentials_file` and the user/password pair.
    pub auth_credential: Option<AuthCredential>,
    /// Client name, used for observability and server-side connection listings.
    pub name: Option<String>,
    /// Timeout for request-reply calls; see [`crate::rpc`].
    pub request_timeout: Duration,
    /// Bounded retry of the initial connection establishment; `None` (the default)
    /// keeps the connect fail-fast. Set through
    /// [`BusOptions::with_initial_connect_retry`].
    pub initial_connect_retry: Option<InitialConnectRetry>,
}

impl std::fmt::Debug for BusOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusOptions")
            .field("url", &redact_userinfo(&self.url))
            .field("credentials_file", &self.credentials_file)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("auth_credential", &self.auth_credential)
            .field("name", &self.name)
            .field("request_timeout", &self.request_timeout)
            .field("initial_connect_retry", &self.initial_connect_retry)
            .finish()
    }
}

impl BusOptions {
    /// Options for a plain URL connection, no credentials, no client name, the
    /// default request timeout.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        BusOptions {
            url: url.into(),
            credentials_file: None,
            username: None,
            password: None,
            auth_credential: None,
            name: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            initial_connect_retry: None,
        }
    }

    /// Sets the nkeys credentials file issued by IAM.
    #[must_use]
    pub fn with_credentials_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.credentials_file = Some(path.into());
        self
    }

    /// Sets the in-memory user JWT credential for an operator-mode (account
    /// resolver) server. The async-nats auth callback reads the current
    /// material on every connect attempt, so updating the credential after a
    /// drop at JWT expiry lets the same client reconnect — no rebuild, no
    /// credentials file, nothing on disk. Mutually exclusive with
    /// [`BusOptions::with_credentials_file`] and
    /// [`BusOptions::with_user_and_password`]; off by default.
    #[must_use]
    pub fn with_auth_credential(mut self, credential: AuthCredential) -> Self {
        self.auth_credential = Some(credential);
        self
    }

    /// Sets a user/password pair for a server with static credentials or an
    /// `authorization` block (per-user subject permissions).
    ///
    /// This is the explicit path because async-nats ignores `user:password` userinfo
    /// embedded in the URL. Mutually exclusive with [`BusOptions::with_credentials_file`];
    /// the pair is validated at connect time and the password is never logged.
    #[must_use]
    pub fn with_user_and_password(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Sets the client name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Overrides the request-reply timeout (default: 5s).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Opts into a bounded retry of the *initial* connection establishment: the dial
    /// is attempted `retries + 1` times, `delay` apart, before the connect gives up
    /// with an error that names the budget. Off by default — without this the connect
    /// is fail-fast. Only establishment is retried: credential and options errors
    /// fail at once, an authentication or authorization refusal is never retried,
    /// and post-connect reconnects remain the client's own, indefinite job.
    #[must_use]
    pub fn with_initial_connect_retry(mut self, retries: u32, delay: Duration) -> Self {
        self.initial_connect_retry = Some(InitialConnectRetry { retries, delay });
        self
    }

    /// Validates the credential fields and returns the user/password pair to
    /// authenticate with, if any. Errors name the problem, never the secret.
    fn credentials(&self) -> SharedResult<Option<(&str, &str)>> {
        if self.auth_credential.is_some()
            && (self.credentials_file.is_some()
                || self.username.is_some()
                || self.password.is_some())
        {
            return Err(
                "ambiguous NATS credentials: an auth credential cannot be combined \
                        with a credentials file or a user/password pair; choose one"
                    .into(),
            );
        }
        match (&self.username, &self.password) {
            (Some(username), Some(password)) => {
                if self.credentials_file.is_some() {
                    return Err("ambiguous NATS credentials: both a credentials file and a \
                                user/password pair are set; choose one"
                        .into());
                }
                Ok(Some((username, password)))
            }
            (Some(_), None) => Err("NATS username is set without a password".into()),
            (None, Some(_)) => Err("NATS password is set without a username".into()),
            (None, None) => Ok(None),
        }
    }

    /// Validates the initial-connect retry policy, if one is set.
    fn initial_connect_retry(&self) -> SharedResult<Option<InitialConnectRetry>> {
        match self.initial_connect_retry {
            Some(retry) if retry.retries > 0 && retry.delay.is_zero() => {
                Err("the initial-connect retry needs a non-zero delay between attempts".into())
            }
            retry => Ok(retry),
        }
    }
}

impl<T: AsRef<str>> From<T> for BusOptions {
    fn from(url: T) -> Self {
        BusOptions::new(url.as_ref())
    }
}

/// A secret configuration value — the static NATS password of a service's
/// bus identity. Deserialized from the plain string (a bare number from the
/// layered config's env parsing stringifies, like every numeric-looking
/// secret), never rendered: `Debug` and `Display` print `<redacted>`.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// Reads the secret value — the only accessor; never logged.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // the env layer infers types, so a bare `12345` password arrives as
        // an integer — stringify it instead of failing the boot
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(text) => Ok(Secret(text)),
            serde_json::Value::Number(number) => Ok(Secret(number.to_string())),
            other => Err(serde::de::Error::custom(format!(
                "expected a string or a number, found {other}"
            ))),
        }
    }
}

/// The event-backbone section of a standalone service's layered
/// configuration: the bus URL plus the optional static authentication of the
/// service's own identity — a user/password pair for a server with static
/// users or an `authorization` block with per-user subject permissions (the
/// standalone-stack shape), or an nkeys credentials file issued by IAM.
///
/// The daemons embed this one type (aliased `EventsConfig`) so the
/// credential rules, the secret redaction and the mapping onto
/// [`BusOptions`] live exactly once, here. The operator-mode in-memory
/// [`AuthCredential`] (ADR-0021) stays a programmatic [`BusOptions`] concern
/// — no JWT or seed ever lands in a config file through this section.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusConfig {
    /// NATS server URL, e.g. `nats://127.0.0.1:4222`. Whether it is required
    /// is the service's own validation rule; this section only carries it.
    #[serde(default)]
    pub nats_url: Option<String>,
    /// The static user of the service's bus identity, set together with
    /// `nats_password`.
    #[serde(default)]
    pub nats_user: Option<String>,
    /// The static password of the service's bus identity. A secret — never
    /// committed, never logged, never rendered.
    #[serde(default)]
    pub nats_password: Option<Secret>,
    /// Path to an nkeys credentials file (`.creds`) issued by IAM, the
    /// alternative to the user/password pair — never both.
    #[serde(default)]
    pub nats_credentials_file: Option<PathBuf>,
}

/// A formatted config is a log line: the URL prints with its userinfo
/// redacted and the password never shows; the unset states stay visible.
impl std::fmt::Debug for BusConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusConfig")
            .field("nats_url", &self.nats_url.as_deref().map(redact_userinfo))
            .field("nats_user", &self.nats_user)
            .field("nats_password", &self.nats_password)
            .field("nats_credentials_file", &self.nats_credentials_file)
            .finish()
    }
}

impl BusConfig {
    /// Validates the authentication combination — a complete user/password
    /// pair, a credentials file, or nothing; never half a pair, never both
    /// kinds — through the very rules [`EventBus::connect`] enforces. The
    /// URL is the service's own validation rule and is not checked here.
    ///
    /// # Errors
    ///
    /// Returns an error naming the problem, never the secret.
    pub fn validate(&self) -> SharedResult<()> {
        self.auth_options().credentials().map(drop)
    }

    /// The validated bus options for `service`: the configured URL, the
    /// client name and the static authentication. The credential combination
    /// is validated here, before any connection is dialed — a half pair or
    /// an ambiguous combination is a config error, not a connect error.
    ///
    /// # Errors
    ///
    /// Returns an error when no URL is configured, or when the credential
    /// combination is invalid; messages name the problem, never the secret.
    pub fn bus_options(&self, service: &str) -> SharedResult<BusOptions> {
        let url = self.nats_url.as_deref().ok_or(
            "a NATS URL is required to build the bus options (the events section's nats_url)",
        )?;
        let mut options = self.auth_options();
        options.url = url.to_string();
        options.name = Some(service.to_string());
        options.credentials()?;
        Ok(options)
    }

    /// The authentication fields as bare [`BusOptions`], so the one
    /// credential validation of this crate covers the config path too.
    fn auth_options(&self) -> BusOptions {
        let mut options = BusOptions::new(String::new());
        options.username = self.nats_user.clone();
        options.password = self
            .nats_password
            .as_ref()
            .map(|password| password.expose().to_string());
        options.credentials_file = self.nats_credentials_file.clone();
        options
    }
}

/// The NATS event bus: typed publish and subscribe over one connection.
///
/// Cloning a bus is cheap and shares the same connection.
#[derive(Clone)]
pub struct EventBus {
    /// Shared async-nats connection; `pub(crate)` for the sibling modules
    /// ([`crate::rpc`], [`crate::stream`]).
    pub(crate) client: nats::Client,
}

impl EventBus {
    /// Connects to NATS.
    ///
    /// Accepts a URL (`EventBus::connect("nats://127.0.0.1:4222")`) or full
    /// [`BusOptions`] for credentials, client name and request timeout.
    ///
    /// The connection fails fast when the server is unreachable, unless the caller
    /// opted into a bounded initial-connect retry through
    /// [`BusOptions::with_initial_connect_retry`] — the dial then repeats, `delay`
    /// apart, until it succeeds or the budget is spent. Only establishment is
    /// retried, and an authentication or authorization refusal fails at once even
    /// with retries configured: no retry fixes a wrong password. Once connected,
    /// reconnects after a server restart are handled automatically, indefinitely,
    /// with subscriptions re-established and publishes buffered in between.
    ///
    /// # Errors
    ///
    /// Returns an error when the credentials are ambiguous (a user/password pair
    /// combined with a credentials file, or only one half of the pair set), when the
    /// retry policy is invalid (a zero delay with retries), when the credentials file
    /// cannot be read or parsed, or when the connection cannot be established
    /// (including the server refusing the credentials) — after the configured retries,
    /// when any. Error messages never contain the password, and any URL userinfo is
    /// redacted.
    pub async fn connect(options: impl Into<BusOptions>) -> SharedResult<EventBus> {
        async {
            let options = options.into();
            let user_password = options.credentials()?;
            let initial_retry = options.initial_connect_retry()?;
            // logs and errors print the URL redacted: it may carry userinfo,
            // and no password ever reaches a log line or an error message
            let url = redact_userinfo(&options.url);
            tracing::debug!(
                url = %url,
                name = options.name.as_deref().unwrap_or_default(),
                credentials = options.credentials_file.is_some(),
                user_password = user_password.is_some(),
                "connecting to NATS"
            );
            let mut nats_options = match &options.auth_credential {
                // The auth callback runs on every connect attempt, reconnects
                // included, so a credential refreshed in memory after a drop
                // at JWT expiry is picked up without rebuilding the client.
                Some(credential) => {
                    let credential = credential.clone();
                    nats::ConnectOptions::with_auth_callback(move |nonce| {
                        let credential = credential.clone();
                        async move { credential.auth_for(&nonce) }
                    })
                }
                None => nats::ConnectOptions::new(),
            }
            .request_timeout(Some(options.request_timeout))
            .max_reconnects(None);
            if let Some(name) = &options.name {
                nats_options = nats_options.name(name);
            }
            if let Some((username, password)) = user_password {
                nats_options =
                    nats_options.user_and_password(username.to_owned(), password.to_owned());
            }
            if let Some(credentials) = &options.credentials_file {
                nats_options = nats_options
                    .credentials_file(credentials)
                    .await
                    .map_err(|e| {
                        format!(
                            "failed to load NATS credentials from {}: {e}",
                            credentials.display()
                        )
                    })?;
            }
            let mut attempts_left = initial_retry.map(|retry| retry.retries).unwrap_or(0);
            let client = loop {
                match nats::connect_with_options(&options.url, nats_options.clone()).await {
                    Ok(client) => break client,
                    Err(error) => {
                        // Authentication and authorization refusals are
                        // deterministic — no retry fixes a wrong password.
                        // The same classification async-nats' own reconnect
                        // loop applies.
                        if matches!(
                            error.kind(),
                            nats::ConnectErrorKind::Authentication
                                | nats::ConnectErrorKind::AuthorizationViolation
                        ) {
                            return Err(
                                format!("failed to connect to NATS at {url}: {error}").into()
                            );
                        }
                        let Some(retry) = initial_retry.filter(|_| attempts_left > 0) else {
                            let budget = match initial_retry {
                                Some(retry) if retry.retries > 0 => {
                                    format!(" after {} retries", retry.retries)
                                }
                                _ => String::new(),
                            };
                            return Err(format!(
                                "failed to connect to NATS at {url}{budget}: {error}"
                            )
                            .into());
                        };
                        attempts_left -= 1;
                        tracing::warn!(
                            url = %url,
                            error = %error,
                            attempts_left,
                            "the initial connection failed, retrying"
                        );
                        futures_timer::Delay::new(retry.delay).await;
                    }
                }
            };
            tracing::debug!(url = %url, "connected to NATS");
            Ok(EventBus { client })
        }
        .instrument(tracing::info_span!("events.connect"))
        .await
    }

    /// The underlying async-nats client, as an escape hatch for the few operations
    /// this crate does not wrap.
    #[must_use]
    pub fn client(&self) -> &nats::Client {
        &self.client
    }

    /// The JetStream wrapper; see [`crate::stream`].
    #[must_use]
    pub fn jetstream(&self) -> JetStream {
        JetStream::new(nats::jetstream::new(self.client.clone()))
    }

    /// Publishes a typed event envelope on a validated subject.
    ///
    /// The envelope is serialized to JSON. This is core NATS publish: fire-and-forget
    /// with at-most-once delivery. For durable delivery with an acknowledgment, use
    /// [`crate::stream::JetStream::publish`].
    ///
    /// # Errors
    ///
    /// Returns an error when the envelope cannot be serialized or the server rejects
    /// the publish (for example an IAM-scoped credential that may not publish on this
    /// subject).
    pub async fn publish<T: Serialize>(
        &self,
        subject: &Subject,
        envelope: &EventEnvelope<T>,
    ) -> SharedResult<()> {
        let span = tracing::debug_span!(
            "events.publish",
            subject = %subject,
            event_id = %envelope.id,
            source = %envelope.source
        );
        async {
            let payload = serde_json::to_vec(envelope)
                .map_err(|e| format!("failed to serialize event for `{subject}`: {e}"))?;
            let bytes = payload.len();
            self.client
                .publish(subject.to_string(), payload.into())
                .await
                .map_err(|e| format!("failed to publish on `{subject}`: {e}"))?;
            // per-message detail: meaningful only next to the id and the source,
            // which the span carries — repeated here so the line stands alone
            tracing::debug!(
                subject = %subject,
                event_id = %envelope.id,
                source = %envelope.source,
                bytes = bytes,
                "the event was sent to the bus"
            );
            Ok(())
        }
        .instrument(span)
        .await
    }

    /// Subscribes with a filter and yields typed envelopes as a stream.
    ///
    /// Each item carries the concrete [`Subject`] the event arrived on (a wildcard
    /// filter receives many) and the envelope parsed into `T`. A message that does not
    /// parse yields an error item; the stream itself stays alive.
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription cannot be established (for example an
    /// IAM-scoped credential that may not subscribe to this filter).
    pub async fn subscribe<T>(
        &self,
        filter: &SubjectFilter,
    ) -> SharedResult<impl Stream<Item = SharedResult<Received<T>>> + Send + Unpin>
    where
        T: DeserializeOwned + Send + 'static,
    {
        let span = tracing::debug_span!("events.subscribe", filter = %filter);
        async {
            let subscriber = self
                .client
                .subscribe(filter.to_string())
                .await
                .map_err(|e| format!("failed to subscribe to `{filter}`: {e}"))?;
            // once per subscription, not once per delivery
            tracing::debug!(filter = %filter, "the subscription is open");
            Ok(subscriber.map(move |message| parse_message::<T>(message)))
        }
        .instrument(span)
        .await
    }

    /// The current connection state, for health checks and reconnect tests.
    #[must_use]
    pub fn connection_state(&self) -> nats::connection::State {
        self.client.connection_state()
    }

    /// Whether the underlying NATS client is currently connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.client.connection_state() == nats::connection::State::Connected
    }
}

/// An event received through the bus: the concrete subject it arrived on, plus the
/// parsed envelope.
#[derive(Debug)]
pub struct Received<T> {
    /// The concrete publish subject of the event (never contains wildcards).
    pub subject: Subject,
    /// The event envelope with its typed payload.
    pub envelope: EventEnvelope<T>,
}

/// Parses one raw NATS message into a typed [`Received`] value.
fn parse_message<T: DeserializeOwned>(message: nats::Message) -> SharedResult<Received<T>> {
    let raw_subject = message.subject.to_string();
    let subject = Subject::parse(&raw_subject).inspect_err(|e| {
        tracing::warn!(subject = %raw_subject, error = %e, "dropping message on an unversioned subject");
    })?;
    let envelope = serde_json::from_slice(&message.payload).inspect_err(|e| {
        tracing::warn!(subject = %raw_subject, error = %e, "dropping message with an unparsable envelope");
    })?;
    Ok(Received { subject, envelope })
}

/// Redacts the userinfo of a URL for display: `nats://user:pass@host` prints as
/// `nats://user:***@host`. The async-nats client ignores URL userinfo (the explicit
/// pair is the only credential path), but a URL may still carry one, and no password
/// may reach a log line, an error message or a `Debug` rendering. Public so every
/// service formatting a configured URL (a `Debug` impl, an error) redacts it the
/// same way.
#[must_use]
pub fn redact_userinfo(url: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "bus-unit-s3cret";

    #[test]
    fn debug_redacts_the_password() {
        let options = BusOptions::new("nats://127.0.0.1:4222")
            .with_user_and_password("bridge", PASSWORD)
            .with_name("debug-test");
        let debug = format!("{options:?}");
        assert!(
            debug.contains("bridge"),
            "the username stays visible: {debug}"
        );
        assert!(
            debug.contains("<redacted>"),
            "the password is redacted: {debug}"
        );
        assert!(
            !debug.contains(PASSWORD),
            "the password must never appear: {debug}"
        );
    }

    #[test]
    fn debug_without_a_password_shows_none() {
        let options = BusOptions::new("nats://127.0.0.1:4222");
        let debug = format!("{options:?}");
        assert!(debug.contains("password: None"), "{debug}");
    }

    #[test]
    fn a_complete_pair_is_accepted() {
        let options =
            BusOptions::new("nats://127.0.0.1:4222").with_user_and_password("bridge", PASSWORD);
        assert_eq!(
            options.credentials().expect("a complete pair is valid"),
            Some(("bridge", PASSWORD))
        );
        assert_eq!(
            BusOptions::new("nats://127.0.0.1:4222")
                .credentials()
                .expect("no credentials at all is valid"),
            None
        );
    }

    #[test]
    fn ambiguous_combinations_are_rejected_without_leaking_the_password() {
        let mut password_only = BusOptions::new("nats://127.0.0.1:4222");
        password_only.password = Some(PASSWORD.to_owned());
        let error = password_only
            .credentials()
            .expect_err("password without username");
        assert!(error.to_string().contains("without a username"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");

        let mut username_only = BusOptions::new("nats://127.0.0.1:4222");
        username_only.username = Some("bridge".to_owned());
        let error = username_only
            .credentials()
            .expect_err("username without password");
        assert!(error.to_string().contains("without a password"), "{error}");

        let both = BusOptions::new("nats://127.0.0.1:4222")
            .with_credentials_file("/run/secrets/nats.creds")
            .with_user_and_password("bridge", PASSWORD);
        let error = both.credentials().expect_err("file and pair together");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");
    }

    #[tokio::test]
    async fn connect_rejects_ambiguous_credentials_before_dialing() {
        // Port 1 is never a NATS server: reaching it would surface a connection
        // error, so the validation message proves the check ran first.
        let mut options = BusOptions::new("nats://127.0.0.1:1");
        options.password = Some(PASSWORD.to_owned());
        let error = EventBus::connect(options)
            .await
            .err()
            .expect("ambiguous credentials must fail before dialing");
        assert!(error.to_string().contains("without a username"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");
    }

    #[test]
    fn the_default_connect_is_fail_fast() {
        let options = BusOptions::new("nats://127.0.0.1:4222");
        assert_eq!(
            options.initial_connect_retry, None,
            "no retry policy unless the caller opts in"
        );
    }

    #[test]
    fn the_builder_opts_into_a_bounded_retry_without_leaking_the_password() {
        let options = BusOptions::new("nats://127.0.0.1:4222")
            .with_user_and_password("bridge", PASSWORD)
            .with_initial_connect_retry(30, Duration::from_millis(1000));
        assert_eq!(
            options.initial_connect_retry,
            Some(InitialConnectRetry {
                retries: 30,
                delay: Duration::from_millis(1000),
            })
        );
        let debug = format!("{options:?}");
        assert!(debug.contains("initial_connect_retry"), "{debug}");
        assert!(!debug.contains(PASSWORD), "{debug}");
    }

    #[tokio::test]
    async fn a_zero_delay_with_retries_is_rejected_before_dialing() {
        // Port 1 is never a NATS server: reaching it would surface a connection
        // error, so the validation message proves the check ran first.
        let error = EventBus::connect(
            BusOptions::new("nats://127.0.0.1:1").with_initial_connect_retry(3, Duration::ZERO),
        )
        .await
        .err()
        .expect("a zero delay with retries must fail before dialing");
        assert!(error.to_string().contains("non-zero delay"), "{error}");

        // Zero retries needs no delay: it is a single, fail-fast attempt.
        let error = EventBus::connect(
            BusOptions::new("nats://127.0.0.1:1").with_initial_connect_retry(0, Duration::ZERO),
        )
        .await
        .err()
        .expect("a dead server still fails");
        assert!(
            error.to_string().contains("failed to connect to NATS"),
            "the validation passed and the dial ran: {error}"
        );
    }

    #[test]
    fn url_userinfo_is_redacted_in_every_rendering() {
        let options = BusOptions::new("nats://bridge:url-s3cret@127.0.0.1:4222");
        let debug = format!("{options:?}");
        assert!(
            !debug.contains("url-s3cret"),
            "Debug may not print the userinfo password: {debug}"
        );
        assert!(
            debug.contains("nats://bridge:***@127.0.0.1:4222"),
            "Debug keeps the redacted URL shape: {debug}"
        );
        assert_eq!(
            redact_userinfo("nats://user:pass@host:4222"),
            "nats://user:***@host:4222"
        );
        assert_eq!(redact_userinfo("nats://host:4222"), "nats://host:4222");
        assert_eq!(
            redact_userinfo("nats://token@host:4222"),
            "nats://***@host:4222"
        );
        assert_eq!(redact_userinfo("not-a-url"), "not-a-url");
    }

    #[tokio::test]
    async fn the_connect_error_redacts_the_url_userinfo() {
        // Port 1 is never a NATS server: the dial fails, and the error (like
        // the retry logs) must carry the redacted URL, never the userinfo.
        let error = EventBus::connect(
            BusOptions::new("nats://bridge:url-s3cret@127.0.0.1:1")
                .with_initial_connect_retry(1, Duration::from_millis(10)),
        )
        .await
        .err()
        .expect("a dead server fails");
        let message = error.to_string();
        assert!(
            message.contains("nats://bridge:***@127.0.0.1:1"),
            "the redacted URL: {message}"
        );
        assert!(
            !message.contains("url-s3cret"),
            "the userinfo password must not leak: {message}"
        );
        assert!(
            message.contains("after 1 retries"),
            "the retry ran (the dial error is not an auth refusal): {message}"
        );
    }

    #[test]
    fn the_auth_credential_debug_is_redacted() {
        let credential = AuthCredential::new("jwt-bearer-value", "SU-seed-value");
        let debug = format!("{credential:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("jwt-bearer-value"), "{debug}");
        assert!(!debug.contains("SU-seed-value"), "{debug}");

        let options = BusOptions::new("nats://127.0.0.1:4222").with_auth_credential(credential);
        let debug = format!("{options:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("jwt-bearer-value"), "{debug}");
        assert!(!debug.contains("SU-seed-value"), "{debug}");
    }

    #[test]
    fn an_auth_credential_excludes_every_other_credential() {
        let credential = AuthCredential::new("jwt", "seed");
        assert!(
            BusOptions::new("nats://127.0.0.1:4222")
                .with_auth_credential(credential.clone())
                .credentials()
                .expect("an auth credential alone is valid")
                .is_none()
        );

        let with_file = BusOptions::new("nats://127.0.0.1:4222")
            .with_auth_credential(credential.clone())
            .with_credentials_file("/run/secrets/nats.creds");
        let error = with_file
            .credentials()
            .expect_err("credential and file together");
        assert!(error.to_string().contains("ambiguous"), "{error}");

        let with_pair = BusOptions::new("nats://127.0.0.1:4222")
            .with_auth_credential(credential)
            .with_user_and_password("bridge", PASSWORD);
        let error = with_pair
            .credentials()
            .expect_err("credential and pair together");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");
    }

    #[tokio::test]
    async fn connect_rejects_an_ambiguous_auth_credential_before_dialing() {
        // Port 1 is never a NATS server: reaching it would surface a connection
        // error, so the validation message proves the check ran first.
        let error = EventBus::connect(
            BusOptions::new("nats://127.0.0.1:1")
                .with_auth_credential(AuthCredential::new("jwt", "seed"))
                .with_user_and_password("bridge", PASSWORD),
        )
        .await
        .err()
        .expect("ambiguous credentials must fail before dialing");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");
    }

    #[test]
    fn the_auth_callback_signs_with_the_current_material() {
        let user = nkeys::KeyPair::new_user();
        let seed = user.seed().expect("a user seed");
        let credential = AuthCredential::new("jwt-one", seed.clone());

        let auth = credential.auth_for(b"nonce-one").expect("auth payload");
        assert_eq!(auth.jwt.as_deref(), Some("jwt-one"));
        let verifier = nkeys::KeyPair::from_public_key(&user.public_key()).expect("user key");
        verifier
            .verify(b"nonce-one", &auth.signature.clone().expect("a signature"))
            .expect("the nonce signature verifies against the user key");

        // After an update the very next attempt uses the new material.
        let renewed = nkeys::KeyPair::new_user();
        let renewed_seed = renewed.seed().expect("a renewed user seed");
        credential.update("jwt-two", renewed_seed);
        let auth = credential.auth_for(b"nonce-two").expect("auth payload");
        assert_eq!(auth.jwt.as_deref(), Some("jwt-two"));
        let verifier =
            nkeys::KeyPair::from_public_key(&renewed.public_key()).expect("renewed user key");
        verifier
            .verify(b"nonce-two", &auth.signature.clone().expect("a signature"))
            .expect("the renewed signature verifies against the renewed key");
    }

    #[test]
    fn a_bad_seed_fails_the_auth_callback_without_leaking_it() {
        let credential = AuthCredential::new("jwt", "not-a-seed");
        let error = credential
            .auth_for(b"nonce")
            .err()
            .expect("a bad seed must fail the auth payload");
        assert!(!error.to_string().contains("not-a-seed"), "{error}");
    }

    #[test]
    fn the_secret_never_renders_but_roundtrips() {
        let secret = Secret::new("bus-config-s3cret");
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert_eq!(format!("{secret}"), "<redacted>");
        assert_eq!(secret.expose(), "bus-config-s3cret");
        // serde is transparent on the way out, tolerant on the way in: the
        // env layer's magic parsing turns a bare number into an integer
        let json = serde_json::to_string(&secret).expect("serialize");
        assert_eq!(json, "\"bus-config-s3cret\"");
        let back: Secret = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.expose(), "bus-config-s3cret");
        let numeric: Secret = serde_json::from_str("12345").expect("a numeric password");
        assert_eq!(numeric.expose(), "12345");
        assert!(serde_json::from_str::<Secret>("true").is_err());
    }

    #[test]
    fn the_bus_config_defaults_to_no_authentication() {
        let config = BusConfig::default();
        assert_eq!(config.nats_url, None);
        assert_eq!(config.nats_user, None);
        assert_eq!(config.nats_password, None);
        assert_eq!(config.nats_credentials_file, None);
        config.validate().expect("no credentials at all is valid");
        let error = config
            .bus_options("svc")
            .expect_err("the URL is required for options");
        assert!(error.to_string().contains("nats_url"), "{error}");

        let config = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            ..BusConfig::default()
        };
        let options = config.bus_options("svc").expect("a bare URL is valid");
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some("svc"));
        assert_eq!(options.username, None);
        assert_eq!(options.password, None);
        assert_eq!(options.credentials_file, None);
    }

    #[test]
    fn a_complete_pair_builds_authenticated_options() {
        let config = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            nats_user: Some("workflows".to_string()),
            nats_password: Some(Secret::new(PASSWORD)),
            nats_credentials_file: None,
        };
        config.validate().expect("a complete pair is valid");
        let options = config.bus_options("aioverload-workflows").expect("options");
        assert_eq!(options.url, "nats://127.0.0.1:4222");
        assert_eq!(options.name.as_deref(), Some("aioverload-workflows"));
        assert_eq!(options.username.as_deref(), Some("workflows"));
        assert_eq!(options.password.as_deref(), Some(PASSWORD));
        assert_eq!(options.credentials_file, None);
    }

    #[test]
    fn a_credentials_file_builds_options_without_the_pair() {
        let config = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            nats_credentials_file: Some(PathBuf::from("/run/secrets/nats.creds")),
            ..BusConfig::default()
        };
        config
            .validate()
            .expect("a credentials file alone is valid");
        let options = config.bus_options("svc").expect("options");
        assert_eq!(
            options.credentials_file.as_deref(),
            Some(std::path::Path::new("/run/secrets/nats.creds"))
        );
        assert_eq!(options.username, None);
    }

    #[test]
    fn an_incomplete_pair_is_refused_before_any_dial_without_leaking() {
        let user_only = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            nats_user: Some("workflows".to_string()),
            ..BusConfig::default()
        };
        let error = user_only.validate().expect_err("user without password");
        assert!(error.to_string().contains("without a password"), "{error}");
        let error = user_only
            .bus_options("svc")
            .expect_err("options refuse the half pair too");
        assert!(error.to_string().contains("without a password"), "{error}");

        let password_only = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            nats_password: Some(Secret::new(PASSWORD)),
            ..BusConfig::default()
        };
        let error = password_only.validate().expect_err("password without user");
        assert!(error.to_string().contains("without a username"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");

        let ambiguous = BusConfig {
            nats_url: Some("nats://127.0.0.1:4222".to_string()),
            nats_user: Some("workflows".to_string()),
            nats_password: Some(Secret::new(PASSWORD)),
            nats_credentials_file: Some(PathBuf::from("/run/secrets/nats.creds")),
        };
        let error = ambiguous.validate().expect_err("file and pair together");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(!error.to_string().contains(PASSWORD), "{error}");
    }

    #[test]
    fn the_bus_config_debug_redacts_the_password_and_the_url_userinfo() {
        let config = BusConfig {
            nats_url: Some("nats://workflows:url-s3cret@127.0.0.1:4222".to_string()),
            nats_user: Some("workflows".to_string()),
            nats_password: Some(Secret::new(PASSWORD)),
            nats_credentials_file: None,
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains(PASSWORD), "{debug}");
        assert!(!debug.contains("url-s3cret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(
            debug.contains("nats://workflows:***@127.0.0.1:4222"),
            "the redacted URL shape: {debug}"
        );
        assert!(
            debug.contains("nats_user: Some(\"workflows\")"),
            "the user stays visible: {debug}"
        );

        let unset = format!("{:?}", BusConfig::default());
        assert!(unset.contains("nats_url: None"), "{unset}");
        assert!(unset.contains("nats_password: None"), "{unset}");
    }
}
