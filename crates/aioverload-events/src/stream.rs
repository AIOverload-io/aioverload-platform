//! JetStream wrapper: durable streams, consumers, publish with ack, replay.
//!
//! Core NATS publish is fire-and-forget; JetStream gives events a home: a stream
//! persists every event published on its subjects, and durable consumers track their
//! progress in the server, surviving disconnects and restarts.
//!
//! The wrapper keeps the platform's types at the edges:
//!
//! - streams are created from a declarative [`StreamSpec`] (name, typed subject
//!   filters, storage, retention);
//! - durable consumers are created from a [`ConsumerSpec`] and always replay from the
//!   beginning of the stream when they are new — a fresh consumer sees history, an
//!   existing one resumes where it left off;
//! - [`JetStream::publish`] returns a [`PublishAck`] from the server;
//! - [`Consumer::messages`] yields typed [`JetMessage`] values, each carrying the
//!   concrete subject, the parsed envelope and the acknowledgment handle.
//!
//! Acknowledgment policy is explicit: a message must be [`ack`](JetMessage::ack)ed
//! once handled, and an unacknowledged message is redelivered after the consumer's
//! `ack_wait`. A message that cannot be parsed surfaces as
//! [`ConsumeError::Malformed`] and is *not* acknowledged by default, so a poison
//! message stays visible instead of disappearing silently; because the raw JetStream
//! message travels in the error, the app can decide to
//! [`skip`](MalformedMessage::skip) or [`terminate`](MalformedMessage::terminate)
//! it — or let it redeliver — instead of being stuck with an infinite redelivery it
//! cannot acknowledge.

use std::fmt;
use std::time::Duration;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use async_nats as nats;
use async_nats::jetstream;
use futures::StreamExt;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::SharedResult;
use crate::events::EventEnvelope;
use crate::subject::{Subject, SubjectFilter};

/// The JetStream acknowledgment returned by [`JetStream::publish`]: which stream
/// stored the event at which sequence, and whether it was deduplicated.
pub use async_nats::jetstream::publish::PublishAck;

/// Default server-side deduplication window of a stream: 2 minutes.
const DEFAULT_DUPLICATE_WINDOW: Duration = Duration::from_secs(2 * 60);

/// Default redelivery delay for an unacknowledged message: 30 seconds.
const DEFAULT_ACK_WAIT: Duration = Duration::from_secs(30);

/// The JetStream context of a bus, obtained through
/// [`EventBus::jetstream`](crate::bus::EventBus::jetstream).
#[derive(Clone)]
pub struct JetStream {
    context: jetstream::Context,
}

impl JetStream {
    pub(crate) fn new(context: jetstream::Context) -> Self {
        JetStream { context }
    }

    /// Creates a stream. The server's create is an upsert: when a stream with that
    /// name already exists, its configuration is updated instead; use
    /// [`JetStream::get_or_create_stream`] for the plain idempotent startup call.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream configuration is invalid or the server
    /// rejects it.
    pub async fn create_stream(&self, spec: &StreamSpec) -> SharedResult<Stream> {
        let span = tracing::info_span!("events.jetstream.create_stream", stream = %spec.name);
        async {
            let stream = self
                .context
                .create_stream(stream_config(spec))
                .await
                .map_err(|e| format!("failed to create stream `{}`: {e}", spec.name))?;
            Ok(Stream::new(spec.name.clone(), stream))
        }
        .instrument(span)
        .await
    }

    /// Gets an existing stream by name.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream does not exist.
    pub async fn get_stream(&self, name: &str) -> SharedResult<Stream> {
        let span = tracing::debug_span!("events.jetstream.get_stream", stream = %name);
        async {
            let stream = self
                .context
                .get_stream(name)
                .await
                .map_err(|e| format!("failed to get stream `{name}`: {e}"))?;
            Ok(Stream::new(name.to_owned(), stream))
        }
        .instrument(span)
        .await
    }

    /// Gets the stream or creates it if missing; the idempotent form of
    /// [`JetStream::create_stream`], safe to call at service startup.
    ///
    /// # Errors
    ///
    /// Returns an error when the server rejects the configuration of a newly created
    /// stream.
    pub async fn get_or_create_stream(&self, spec: &StreamSpec) -> SharedResult<Stream> {
        let span =
            tracing::debug_span!("events.jetstream.get_or_create_stream", stream = %spec.name);
        async {
            let stream = self
                .context
                .get_or_create_stream(stream_config(spec))
                .await
                .map_err(|e| format!("failed to get or create stream `{}`: {e}", spec.name))?;
            Ok(Stream::new(spec.name.clone(), stream))
        }
        .instrument(span)
        .await
    }

    /// Publishes a typed event envelope on a validated subject and returns the
    /// server's acknowledgment: durable delivery.
    ///
    /// No deduplication happens on this path: the stream's `duplicate_window` only
    /// bites when a message carries a `Nats-Msg-Id` header, which plain publish never
    /// sets. Use [`JetStream::publish_with_id`] for that.
    ///
    /// # Errors
    ///
    /// Returns an error when no stream captures the subject, or the server rejects the
    /// publish.
    pub async fn publish<T: Serialize>(
        &self,
        subject: &Subject,
        envelope: &EventEnvelope<T>,
    ) -> SharedResult<PublishAck> {
        let span = tracing::debug_span!(
            "events.jetstream.publish",
            subject = %subject,
            event_id = %envelope.id,
            source = %envelope.source
        );
        async {
            let payload = serde_json::to_vec(envelope)
                .map_err(|e| format!("failed to serialize event for `{subject}`: {e}"))?;
            let bytes = payload.len();
            let ack = self
                .context
                .publish(subject.to_string(), payload.into())
                .await
                .map_err(|e| format!("failed to publish on `{subject}`: {e}"))?
                .await
                .map_err(|e| format!("no JetStream acknowledgment for `{subject}`: {e}"))?;
            // per-message detail: the subject and the size the stream stored
            tracing::debug!(
                subject = %subject,
                bytes = bytes,
                "the event was appended to the stream"
            );
            Ok(ack)
        }
        .instrument(span)
        .await
    }

    /// Like [`JetStream::publish`], with a deduplication id: the message carries the
    /// `Nats-Msg-Id` header, so re-publishing the same id within the stream's
    /// `duplicate_window` stores the event once and the second [`PublishAck`] reports
    /// `duplicate == true` with the original stream sequence.
    ///
    /// The id should be stable and bounded (an envelope id, a content hash): the
    /// server keeps a window of them per stream.
    ///
    /// # Errors
    ///
    /// Same as [`JetStream::publish`].
    pub async fn publish_with_id<T: Serialize>(
        &self,
        subject: &Subject,
        envelope: &EventEnvelope<T>,
        message_id: &str,
    ) -> SharedResult<PublishAck> {
        let span = tracing::debug_span!(
            "events.jetstream.publish",
            subject = %subject,
            event_id = %envelope.id,
            source = %envelope.source,
            message_id = %message_id
        );
        async {
            let payload = serde_json::to_vec(envelope)
                .map_err(|e| format!("failed to serialize event for `{subject}`: {e}"))?;
            let bytes = payload.len();
            let mut headers = nats::HeaderMap::new();
            headers.insert(nats::header::NATS_MESSAGE_ID, message_id.to_owned());
            let ack = self
                .context
                .publish_with_headers(subject.to_string(), headers, payload.into())
                .await
                .map_err(|e| format!("failed to publish on `{subject}`: {e}"))?
                .await
                .map_err(|e| format!("no JetStream acknowledgment for `{subject}`: {e}"))?;
            tracing::debug!(
                subject = %subject,
                bytes = bytes,
                "the event was appended to the stream"
            );
            Ok(ack)
        }
        .instrument(span)
        .await
    }

    /// Publishes raw payload bytes on a validated subject with the given
    /// headers and returns the server's acknowledgment.
    ///
    /// This is the command path ([`crate::command`]): the publisher hashes
    /// the exact bytes before publishing, so the payload travels as bytes
    /// (never re-serialized here), and the publisher proof and the
    /// deduplication id travel as headers.
    ///
    /// # Errors
    ///
    /// Same as [`JetStream::publish`].
    pub async fn publish_with_headers(
        &self,
        subject: &Subject,
        headers: nats::HeaderMap,
        payload: Vec<u8>,
    ) -> SharedResult<PublishAck> {
        let span = tracing::debug_span!("events.jetstream.publish", subject = %subject);
        async {
            let bytes = payload.len();
            let ack = self
                .context
                .publish_with_headers(subject.to_string(), headers, payload.into())
                .await
                .map_err(|e| format!("failed to publish on `{subject}`: {e}"))?
                .await
                .map_err(|e| format!("no JetStream acknowledgment for `{subject}`: {e}"))?;
            // the size only: the headers carry the proof and the message id
            tracing::debug!(
                subject = %subject,
                bytes = bytes,
                "the event was appended to the stream"
            );
            Ok(ack)
        }
        .instrument(span)
        .await
    }
}

/// Declarative JetStream configuration: which subjects a stream captures and how it
/// keeps them.
#[derive(Debug, Clone)]
pub struct StreamSpec {
    /// Stream name, e.g. `SANDBOX`.
    pub name: String,
    /// The typed filters whose matching subjects the stream captures.
    pub subjects: Vec<SubjectFilter>,
    /// Where the stream stores messages.
    pub storage: Storage,
    /// How long messages are kept.
    pub retention: Retention,
    /// Server-side deduplication window, active for messages published with an id
    /// through [`JetStream::publish_with_id`].
    pub duplicate_window: Duration,
}

impl StreamSpec {
    /// A stream with file storage, limits retention and the default 2-minute
    /// duplicate window.
    #[must_use]
    pub fn new(name: impl Into<String>, subjects: Vec<SubjectFilter>) -> Self {
        StreamSpec {
            name: name.into(),
            subjects,
            storage: Storage::File,
            retention: Retention::Limits,
            duplicate_window: DEFAULT_DUPLICATE_WINDOW,
        }
    }

    /// Overrides the storage backend.
    #[must_use]
    pub fn with_storage(mut self, storage: Storage) -> Self {
        self.storage = storage;
        self
    }

    /// Overrides the retention policy.
    #[must_use]
    pub fn with_retention(mut self, retention: Retention) -> Self {
        self.retention = retention;
        self
    }

    /// Overrides the deduplication window.
    #[must_use]
    pub fn with_duplicate_window(mut self, window: Duration) -> Self {
        self.duplicate_window = window;
        self
    }
}

/// Where a stream keeps its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// On disk; survives server restarts (the default).
    File,
    /// In memory; fastest, lost on restart.
    Memory,
}

/// How long a stream keeps its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// Keeps messages until age/size limits (the default): consumers can replay.
    Limits,
    /// Keeps messages until all consumers have acknowledged them.
    Interest,
    /// Keeps one copy per unique subject until it is acknowledged (work queues).
    WorkQueue,
}

/// Builds the async-nats stream configuration from the declarative spec.
fn stream_config(spec: &StreamSpec) -> jetstream::stream::Config {
    jetstream::stream::Config {
        name: spec.name.clone(),
        subjects: spec.subjects.iter().map(|f| f.to_string()).collect(),
        storage: match spec.storage {
            Storage::File => jetstream::stream::StorageType::File,
            Storage::Memory => jetstream::stream::StorageType::Memory,
        },
        retention: match spec.retention {
            Retention::Limits => jetstream::stream::RetentionPolicy::Limits,
            Retention::Interest => jetstream::stream::RetentionPolicy::Interest,
            Retention::WorkQueue => jetstream::stream::RetentionPolicy::WorkQueue,
        },
        duplicate_window: spec.duplicate_window,
        ..Default::default()
    }
}

/// A handle to a JetStream stream.
#[derive(Clone)]
pub struct Stream {
    name: String,
    inner: jetstream::stream::Stream,
}

impl Stream {
    fn new(name: String, inner: jetstream::stream::Stream) -> Self {
        Stream { name, inner }
    }

    /// The stream name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Fresh state from the server: message counts, subjects, configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the server cannot be reached.
    pub async fn info(&self) -> SharedResult<jetstream::stream::Info> {
        Ok(self
            .inner
            .get_info()
            .await
            .map_err(|e| format!("failed to get info of stream `{}`: {e}", self.name))?)
    }

    /// Gets the durable consumer or creates it if missing, always with explicit
    /// acknowledgments. A newly created consumer replays from the beginning of the
    /// stream; an existing one resumes where it left off.
    ///
    /// # Errors
    ///
    /// Returns an error when the server rejects the consumer configuration.
    pub async fn durable_consumer(&self, spec: &ConsumerSpec) -> SharedResult<Consumer> {
        let span = tracing::debug_span!(
            "events.stream.durable_consumer",
            stream = %self.name,
            durable = %spec.durable_name
        );
        async {
            let config = jetstream::consumer::pull::Config {
                durable_name: Some(spec.durable_name.clone()),
                filter_subject: spec
                    .filter
                    .as_ref()
                    .map(|filter| filter.to_string())
                    .unwrap_or_default(),
                ack_wait: spec.ack_wait,
                deliver_policy: match spec.deliver_policy {
                    DeliverPolicy::All => jetstream::consumer::DeliverPolicy::All,
                    DeliverPolicy::Last => jetstream::consumer::DeliverPolicy::Last,
                    DeliverPolicy::New => jetstream::consumer::DeliverPolicy::New,
                },
                ..Default::default()
            };
            let consumer = self
                .inner
                .get_or_create_consumer(&spec.durable_name, config)
                .await
                .map_err(|e| {
                    format!(
                        "failed to get or create consumer `{}` on stream `{}`: {e}",
                        spec.durable_name, self.name
                    )
                })?;
            Ok(Consumer { inner: consumer })
        }
        .instrument(span)
        .await
    }
}

/// Declarative durable consumer configuration.
#[derive(Debug, Clone)]
pub struct ConsumerSpec {
    /// Durable name: the consumer's identity and progress, stable across restarts.
    pub durable_name: String,
    /// Restricts the consumer to a subset of the stream's subjects, when set.
    pub filter: Option<SubjectFilter>,
    /// How long an unacknowledged message waits before redelivery (default 30s).
    pub ack_wait: Duration,
    /// Where a new consumer starts; the default replays the whole history.
    pub deliver_policy: DeliverPolicy,
}

impl ConsumerSpec {
    /// A consumer spec that replays everything captured by `filter` (or the whole
    /// stream when `filter` is `None`), with explicit acks and the default 30s
    /// `ack_wait`.
    #[must_use]
    pub fn new(durable_name: impl Into<String>, filter: Option<SubjectFilter>) -> Self {
        ConsumerSpec {
            durable_name: durable_name.into(),
            filter,
            ack_wait: DEFAULT_ACK_WAIT,
            deliver_policy: DeliverPolicy::All,
        }
    }

    /// Sets the filter selecting which of the stream's subjects the consumer sees.
    #[must_use]
    pub fn with_filter(mut self, filter: Option<SubjectFilter>) -> Self {
        self.filter = filter;
        self
    }

    /// Overrides the redelivery delay for unacknowledged messages.
    #[must_use]
    pub fn with_ack_wait(mut self, ack_wait: Duration) -> Self {
        self.ack_wait = ack_wait;
        self
    }

    /// Overrides where a new consumer starts.
    #[must_use]
    pub fn with_deliver_policy(mut self, policy: DeliverPolicy) -> Self {
        self.deliver_policy = policy;
        self
    }
}

/// Where a newly created consumer starts in the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeliverPolicy {
    /// The oldest message still in the stream: a new consumer replays the whole
    /// history (the default).
    #[default]
    All,
    /// The last message in the stream.
    Last,
    /// Only messages published after the consumer was created.
    New,
}

/// A durable JetStream consumer on a stream.
#[derive(Clone)]
pub struct Consumer {
    inner: jetstream::consumer::PullConsumer,
}

impl Consumer {
    /// Starts consuming the stream and yields typed messages as a stream.
    ///
    /// The pull-based stream ends only when the consumer is deleted; use it with
    /// `futures::StreamExt`. Every item must be [`ack`](JetMessage::ack)ed once
    /// handled, or it will be redelivered after `ack_wait`. A message that does not
    /// parse into the expected event surfaces as [`ConsumeError::Malformed`],
    /// unacknowledged, with the raw JetStream message carried along so the app can
    /// skip, terminate or redeliver it.
    ///
    /// # Errors
    ///
    /// Returns an error when the server rejects the pull requests.
    pub async fn messages<T>(
        &self,
    ) -> SharedResult<impl futures::Stream<Item = Result<JetMessage<T>, ConsumeError>> + Send + Unpin>
    where
        T: DeserializeOwned + Send + 'static,
    {
        let span = tracing::debug_span!("events.consumer.messages");
        async {
            let messages = self
                .inner
                .messages()
                .await
                .map_err(|e| format!("failed to start consuming: {e}"))?;
            Ok(messages.map(move |message| parse_jet_message(message)))
        }
        .instrument(span)
        .await
    }

    /// Starts consuming raw JetStream messages — the command guard's path
    /// ([`crate::command_guard`]): it hashes the exact received bytes, so it
    /// parses envelopes itself instead of consuming typed messages.
    ///
    /// # Errors
    ///
    /// Returns an error when the server rejects the pull requests.
    pub(crate) async fn raw_messages(&self) -> SharedResult<jetstream::consumer::pull::Stream> {
        Ok(self
            .inner
            .messages()
            .await
            .map_err(|e| format!("failed to start consuming: {e}"))?)
    }
}

/// One event delivered by JetStream: the concrete subject, the parsed envelope and
/// the acknowledgment handle.
#[derive(Debug)]
pub struct JetMessage<T> {
    /// The concrete publish subject of the event (never contains wildcards).
    pub subject: Subject,
    /// The event envelope with its typed payload.
    pub envelope: EventEnvelope<T>,
    message: jetstream::Message,
}

impl<T> JetMessage<T> {
    /// Acknowledges the message: handled, do not redeliver.
    ///
    /// # Errors
    ///
    /// Returns an error when the acknowledgment cannot be delivered.
    pub async fn ack(&self) -> SharedResult<()> {
        let span = tracing::debug_span!("events.message.ack", subject = %self.subject);
        async {
            Ok(self
                .message
                .ack()
                .await
                .map_err(|e| format!("failed to acknowledge the message: {e}"))?)
        }
        .instrument(span)
        .await
    }

    /// Negatively acknowledges with a redelivery delay: not handled (yet), redeliver
    /// after `delay`.
    ///
    /// # Errors
    ///
    /// Returns an error when the negative acknowledgment cannot be delivered.
    pub async fn nak_with_delay(&self, delay: Duration) -> SharedResult<()> {
        let span = tracing::debug_span!(
            "events.message.nak",
            subject = %self.subject,
            delay_ms = delay.as_millis() as u64
        );
        async {
            Ok(self
                .message
                .ack_with(jetstream::AckKind::Nak(Some(delay)))
                .await
                .map_err(|e| format!("failed to negatively acknowledge the message: {e}"))?)
        }
        .instrument(span)
        .await
    }
}

/// Parses one raw JetStream message into a typed [`JetMessage`], or a
/// [`ConsumeError`] that keeps the raw message when parsing failed.
fn parse_jet_message<T, E>(
    message: Result<jetstream::Message, E>,
) -> Result<JetMessage<T>, ConsumeError>
where
    T: DeserializeOwned,
    E: std::error::Error + Send + Sync + 'static,
{
    let message = message.map_err(|e| ConsumeError::Transport(e.into()))?;
    let raw_subject = message.subject.to_string();
    let subject = match Subject::parse(&raw_subject) {
        Ok(subject) => subject,
        Err(error) => {
            tracing::warn!(subject = %raw_subject, error = %error, "message on an unversioned subject");
            return Err(ConsumeError::Malformed(Box::new(MalformedMessage {
                message,
                subject: raw_subject,
                cause: format!("unparsable subject: {error}"),
            })));
        }
    };
    let envelope: EventEnvelope<T> = match serde_json::from_slice(&message.payload) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(subject = %raw_subject, error = %error, "message with an unparsable envelope");
            return Err(ConsumeError::Malformed(Box::new(MalformedMessage {
                message,
                subject: raw_subject,
                cause: format!("unparsable event envelope: {error}"),
            })));
        }
    };
    // the delivery itself: the id makes the line traceable back to the publish,
    // and `delivered > 1` says the server handed this message out before
    match message.info() {
        Ok(info) => tracing::debug!(
            subject = %raw_subject,
            event_id = %envelope.id,
            delivered = info.delivered,
            redelivered = info.delivered > 1,
            "a message was delivered"
        ),
        // the info travels in a reply the server may not have answered: the
        // line is emitted either way, the delivery count only when it is known
        Err(_) => tracing::debug!(
            subject = %raw_subject,
            event_id = %envelope.id,
            "a message was delivered"
        ),
    }
    Ok(JetMessage {
        subject,
        envelope,
        message,
    })
}

/// What went wrong while consuming typed messages from a JetStream stream.
#[derive(Debug)]
pub enum ConsumeError {
    /// The message could not be parsed into the expected event. The raw JetStream
    /// message is carried along (boxed with the error, it is large) so the app can
    /// still act on it — see [`MalformedMessage::skip`],
    /// [`MalformedMessage::terminate`] and [`MalformedMessage::raw`].
    Malformed(Box<MalformedMessage>),
    /// The pull failed at the transport level. JetStream retries internally; this
    /// surfaces the failure for observability.
    Transport(Box<dyn std::error::Error + Send + Sync>),
}

impl ConsumeError {
    /// The malformed message, when the error carries one.
    #[must_use]
    pub fn malformed(&self) -> Option<&MalformedMessage> {
        match self {
            ConsumeError::Malformed(malformed) => Some(malformed),
            ConsumeError::Transport(_) => None,
        }
    }
}

impl fmt::Display for ConsumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsumeError::Malformed(malformed) => {
                write!(
                    f,
                    "malformed message on `{}`: {}",
                    malformed.subject, malformed.cause
                )
            }
            ConsumeError::Transport(error) => write!(f, "JetStream transport error: {error}"),
        }
    }
}

impl std::error::Error for ConsumeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConsumeError::Transport(error) => Some(error.as_ref()),
            ConsumeError::Malformed(_) => None,
        }
    }
}

/// A message that could not be parsed into the expected event, with the raw
/// JetStream message kept so the app can act on it instead of watching an
/// unacknowledgable message redeliver forever.
#[derive(Debug)]
pub struct MalformedMessage {
    message: jetstream::Message,
    subject: String,
    cause: String,
}

impl MalformedMessage {
    /// The subject the message arrived on.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Why the message could not be parsed.
    #[must_use]
    pub fn cause(&self) -> &str {
        &self.cause
    }

    /// The raw JetStream message: the full escape hatch for ack, nak, term or
    /// inspection through async-nats.
    #[must_use]
    pub fn raw(&self) -> &jetstream::Message {
        &self.message
    }

    /// Acknowledges the poison message as handled: it will never be redelivered.
    ///
    /// # Errors
    ///
    /// Returns an error when the acknowledgment cannot be delivered.
    pub async fn skip(&self) -> SharedResult<()> {
        Ok(self
            .message
            .ack()
            .await
            .map_err(|e| format!("failed to skip the malformed message: {e}"))?)
    }

    /// Terminates the poison message: no redelivery, even under a `max_deliver`
    /// policy — the semantically right end for a message the app will never be able
    /// to parse.
    ///
    /// # Errors
    ///
    /// Returns an error when the termination cannot be delivered.
    pub async fn terminate(&self) -> SharedResult<()> {
        Ok(self
            .message
            .ack_with(jetstream::AckKind::Term)
            .await
            .map_err(|e| format!("failed to terminate the malformed message: {e}"))?)
    }
}
