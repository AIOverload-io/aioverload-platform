//! The NATS bus: the platform's single door to NATS.
//!
//! [`EventBus::connect`] is the only entry point to NATS in the platform. It accepts a
//! plain URL for local development and, through [`BusOptions`], everything a
//! production service needs — the nkeys credentials file that IAM issues per
//! principal, so subject-scoped credentials plug in without touching this crate, and
//! an explicit user/password pair for servers with static credentials or an
//! `authorization` block (the async-nats client ignores `user:password` userinfo in
//! the URL, so the pair is a first-class option, validated at connect time and never
//! logged).
//!
//! Reconnects are handled by the client itself: it reconnects indefinitely with backoff
//! and re-establishes subscriptions, buffering publishes while disconnected. The bus
//! adds the typed layer on top:
//!
//! - [`EventBus::publish`] serializes an [`crate::events::EventEnvelope`] to JSON and
//!   publishes it on a validated [`crate::subject::Subject`].
//! - [`EventBus::subscribe`] returns a stream of envelopes parsed back into the
//!   consumer's payload type, each with the concrete subject it arrived on.

use std::path::PathBuf;
use std::time::Duration;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use async_nats as nats;
use futures::{Stream, StreamExt};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::SharedResult;
use crate::events::EventEnvelope;
use crate::stream::JetStream;
use crate::subject::{Subject, SubjectFilter};

/// Default timeout for request-reply calls made through [`crate::rpc`].
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Client name, used for observability and server-side connection listings.
    pub name: Option<String>,
    /// Timeout for request-reply calls; see [`crate::rpc`].
    pub request_timeout: Duration,
}

impl std::fmt::Debug for BusOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusOptions")
            .field("url", &self.url)
            .field("credentials_file", &self.credentials_file)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("name", &self.name)
            .field("request_timeout", &self.request_timeout)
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
            name: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Sets the nkeys credentials file issued by IAM.
    #[must_use]
    pub fn with_credentials_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.credentials_file = Some(path.into());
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

    /// Validates the credential fields and returns the user/password pair to
    /// authenticate with, if any. Errors name the problem, never the secret.
    fn credentials(&self) -> SharedResult<Option<(&str, &str)>> {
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
}

impl<T: AsRef<str>> From<T> for BusOptions {
    fn from(url: T) -> Self {
        BusOptions::new(url.as_ref())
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
    /// The connection fails fast when the server is unreachable; once connected,
    /// reconnects after a server restart are handled automatically, indefinitely, with
    /// subscriptions re-established and publishes buffered in between.
    ///
    /// # Errors
    ///
    /// Returns an error when the credentials are ambiguous (a user/password pair
    /// combined with a credentials file, or only one half of the pair set), when the
    /// credentials file cannot be read or parsed, or when the connection cannot be
    /// established (including the server refusing the credentials). Error messages
    /// never contain the password.
    pub async fn connect(options: impl Into<BusOptions>) -> SharedResult<EventBus> {
        async {
            let options = options.into();
            let user_password = options.credentials()?;
            tracing::debug!(
                url = %options.url,
                name = options.name.as_deref().unwrap_or_default(),
                credentials = options.credentials_file.is_some(),
                user_password = user_password.is_some(),
                "connecting to NATS"
            );
            let mut nats_options = nats::ConnectOptions::new()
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
            let client = nats::connect_with_options(&options.url, nats_options)
                .await
                .map_err(|e| format!("failed to connect to NATS at {}: {e}", options.url))?;
            tracing::debug!(url = %options.url, "connected to NATS");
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
            Ok(self
                .client
                .publish(subject.to_string(), payload.into())
                .await
                .map_err(|e| format!("failed to publish on `{subject}`: {e}"))?)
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
}
