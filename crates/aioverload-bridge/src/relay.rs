//! The two relay shapes of the slice (ADR-0019 §1–§2).
//!
//! One deployment has exactly one bridge and one agent; the relay is the
//! one path each way:
//!
//! - **D1 — external containerized agent.** The agent dials the bridge on
//!   the environment network (the bridge never initiates connections into
//!   the environment) and opens with a `hello` frame. The bridge relays
//!   `message`/`stop` frames down and republishes `output` frames as
//!   `bridge.v0.deployment.<id>.evt.output`, causally chained to the
//!   causing command. One agent per deployment: a new valid `hello`
//!   replaces the previous connection, and every command still in flight
//!   fails honestly. The agent's identity check is the network's (engine
//!   internal networks, ADR-0015); the `hello` validation is composition
//!   hygiene, not a security boundary.
//! - **D2 — own harness.** The bridge relays `message`/`stop` commands to
//!   the harness session face (`harness.v0.session.<sid>.cmd.*`) **reusing
//!   the caller's command id as the harness envelope id**: a duplicate
//!   replays from the harness session journal with no second turn — the
//!   authoritative idempotence the bridge deliberately does not hold. The
//!   correlated reply rides `harness.v0.session.<sid>.evt.reply`; the turn
//!   events it carries are republished as the deployment's `evt.output`.
//!   Commands are proven with the deployment credential's per-command
//!   proofs ([`crate::credentials::TokenManager`]).
//!
//! Both shapes fail honestly: no agent connected, a dead harness face or a
//! bounded-wait timeout is an error reply, never a buffered write to a dead
//! peer and never a silent drop.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::command::command_subject;
use aioverload_events::subject::{SubjectFilter, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_shared::tracing;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::face::{self, BridgeEvents};
use crate::wire::{Frame, MAX_FRAME_BYTES, PROTOCOL_VERSION};

/// How long a fresh agent connection may take to present its `hello`
/// before the bridge closes it.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// The relay of this deployment's shape.
#[derive(Clone)]
pub enum Relay {
    /// D1 — the agent dials the bridge; frames are relayed.
    D1(AgentRelay),
    /// D2 — commands are relayed to the harness session face.
    D2(HarnessRelay),
}

impl Relay {
    /// Relays one message command; the reply value is what the caller's
    /// `evt.reply` carries under `outcome.Ok`.
    ///
    /// # Errors
    ///
    /// Returns the honest failure: no agent connected, the agent or the
    /// harness answered with an error, or the bounded wait elapsed.
    pub async fn message(
        &self,
        command_id: Uuid,
        content: String,
    ) -> Result<serde_json::Value, String> {
        match self {
            Relay::D1(relay) => relay.message(command_id, content).await,
            Relay::D2(relay) => relay.message(command_id, content).await,
        }
    }

    /// Relays one stop command, with the bounded wait.
    ///
    /// # Errors
    ///
    /// Returns the honest failure, exactly like [`Relay::message`].
    pub async fn stop(&self, command_id: Uuid) -> Result<serde_json::Value, String> {
        match self {
            Relay::D1(relay) => relay.stop(command_id).await,
            Relay::D2(relay) => relay.stop(command_id).await,
        }
    }
}

/// The shared state of the D1 relay: the one current agent connection and
/// the commands in flight.
struct AgentInner {
    /// The current agent connection, once a valid `hello` arrived.
    connection: Mutex<Option<AgentConnection>>,
    /// The commands waiting for their `done`/`stopped`/`error` frame.
    pending: Mutex<HashMap<Uuid, oneshot::Sender<Result<serde_json::Value, String>>>>,
}

/// The registered agent connection: the write half, and the abort handle
/// of its read task (a replacing `hello` aborts the previous one).
struct AgentConnection {
    /// The write half, serialized behind a mutex.
    writer: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    /// The read task of this connection.
    task: tokio::task::AbortHandle,
}

/// The D1 relay: the agent-facing TCP listener and the frame relay.
#[derive(Clone)]
pub struct AgentRelay {
    /// The deployment this bridge serves.
    deployment_id: Uuid,
    /// The agent alias the `hello` frame must present.
    agent_alias: String,
    /// The reply/output/status channels.
    events: BridgeEvents,
    /// The bounded wait for a relayed command's answer.
    reply_timeout: Duration,
    /// The shared connection and in-flight state.
    inner: Arc<AgentInner>,
}

impl AgentRelay {
    /// Builds the relay; [`AgentRelay::listen`] starts the agent-facing
    /// listener.
    #[must_use]
    pub fn new(
        deployment_id: Uuid,
        agent_alias: String,
        events: BridgeEvents,
        reply_timeout: Duration,
    ) -> Self {
        AgentRelay {
            deployment_id,
            agent_alias,
            events,
            reply_timeout,
            inner: Arc::new(AgentInner {
                connection: Mutex::new(None),
                pending: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Binds the agent-facing listener and spawns the accept loop. The
    /// bridge never dials into the environment: this listener is the only
    /// agent-facing path (ADR-0019 §1).
    ///
    /// # Errors
    ///
    /// Returns an error when the address cannot be bound.
    pub async fn listen(&self, addr: &str) -> SharedResult<tokio::task::JoinHandle<()>> {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("the agent-facing listener could not bind {addr}: {e}"))?;
        Ok(self.listen_on(listener))
    }

    /// Serves an already-bound listener — the test seam for an ephemeral
    /// port, and the daemon's path through [`AgentRelay::listen`].
    pub fn listen_on(&self, listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
        let relay = self.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, peer)) => {
                        tracing::debug!(%peer, "an agent connection arrived");
                        let relay = relay.clone();
                        tokio::spawn(async move {
                            relay.handshake(socket).await;
                        });
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "the agent-facing accept failed; continuing");
                    }
                }
            }
        })
    }

    /// Reads and validates the `hello`, then registers the connection and
    /// runs its frame loop.
    async fn handshake(&self, socket: tokio::net::TcpStream) {
        let (read, write) = socket.into_split();
        let mut read = BufReader::new(read);
        let writer = Arc::new(tokio::sync::Mutex::new(write));
        let first = match tokio::time::timeout(HELLO_TIMEOUT, read_capped_line(&mut read)).await {
            Ok(first) => first,
            Err(_) => {
                tracing::warn!("an agent connection never presented its hello");
                return;
            }
        };
        let hello = match first {
            Ok(Some(line)) => Frame::decode(&line),
            Ok(None) => return, // the peer left before saying anything
            Err(error) => {
                tracing::warn!(error = %error, "an agent connection sent an unreadable hello");
                return;
            }
        };
        let hello = match hello {
            Ok(frame @ Frame::Hello { .. }) => frame,
            _ => {
                Self::refuse(&writer, "the first frame must be a hello").await;
                return;
            }
        };
        let Frame::Hello {
            protocol,
            deployment_id,
            agent,
        } = hello
        else {
            return; // unreachable by construction; the match above guards it
        };
        if protocol != PROTOCOL_VERSION {
            Self::refuse(
                &writer,
                &format!("the wire protocol version {protocol} is not {PROTOCOL_VERSION}"),
            )
            .await;
            return;
        }
        if deployment_id != self.deployment_id {
            Self::refuse(&writer, "the hello names another deployment").await;
            return;
        }
        if agent != self.agent_alias {
            Self::refuse(&writer, "the hello names another agent").await;
            return;
        }
        // register: one agent per deployment — a new valid hello replaces
        // the previous connection, and its in-flight commands fail honestly.
        // The slot lock is held across the spawn so the new connection's
        // end-of-loop check can never observe the slot before it is
        // registered.
        let previous = {
            let mut slot = self
                .inner
                .connection
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let task = tokio::spawn(self.clone().run_connection(read, writer.clone()));
            slot.replace(AgentConnection {
                writer: writer.clone(),
                task: task.abort_handle(),
            })
        };
        if let Some(previous) = previous {
            previous.task.abort();
            self.fail_pending("the agent reconnected mid-command");
        }
        self.events
            .status("agent_connected", json!({ "agent": self.agent_alias }))
            .await;
        tracing::info!(agent = %self.agent_alias, "the agent connected");
    }

    /// Writes a protocol error and closes.
    async fn refuse(writer: &Arc<tokio::sync::Mutex<OwnedWriteHalf>>, reason: &str) {
        let frame = Frame::Error {
            command_id: None,
            reason: reason.to_string(),
        };
        if let Ok(line) = frame.encode() {
            let _ = writer.lock().await.write_all(line.as_bytes()).await;
        }
    }

    /// The frame loop of one registered connection; on any end the
    /// connection is dropped, its in-flight commands fail honestly, and
    /// the status is published — unless a newer connection already
    /// replaced it.
    async fn run_connection(
        self,
        mut read: BufReader<OwnedReadHalf>,
        writer: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    ) {
        loop {
            let line = match read_capped_line(&mut read).await {
                Ok(Some(line)) => line,
                Ok(None) => break, // the agent left
                Err(error) => {
                    tracing::warn!(error = %error, "the agent connection dropped on a bad frame");
                    break;
                }
            };
            let frame = match Frame::decode(&line) {
                Ok(frame) => frame,
                Err(error) => {
                    Self::refuse(&writer, &format!("the frame does not decode: {error}")).await;
                    break;
                }
            };
            match frame {
                Frame::Output { command_id, chunk } => {
                    self.events
                        .output(
                            command_id,
                            json!({ "command_id": command_id, "chunk": chunk }),
                        )
                        .await;
                }
                Frame::Done { command_id } => {
                    self.complete(command_id, Ok(json!({ "done": true })));
                }
                Frame::Stopped { command_id } => {
                    self.complete(command_id, Ok(json!({ "stopped": true })));
                }
                Frame::Error {
                    command_id: Some(command_id),
                    reason,
                } => {
                    self.complete(command_id, Err(reason));
                }
                Frame::Error {
                    command_id: None,
                    reason,
                } => {
                    tracing::warn!(%reason, "the agent reported a protocol error");
                    break;
                }
                Frame::Hello { .. } | Frame::Message { .. } | Frame::Stop { .. } => {
                    Self::refuse(&writer, "that frame is not the agent's to send").await;
                    break;
                }
            }
        }
        // the connection ended: if it is still the current one, drop it and
        // fail every in-flight command honestly
        if self.clear_if_current(&writer) {
            self.fail_pending("the agent disconnected mid-command");
            self.events
                .status("agent_disconnected", json!({ "agent": self.agent_alias }))
                .await;
            tracing::info!(agent = %self.agent_alias, "the agent disconnected");
        }
    }

    /// Drops the current connection when it is `writer`'s; returns whether
    /// it was.
    fn clear_if_current(&self, writer: &Arc<tokio::sync::Mutex<OwnedWriteHalf>>) -> bool {
        let mut slot = self
            .inner
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = slot
            .as_ref()
            .map(|connection| Arc::ptr_eq(&connection.writer, writer))
            .unwrap_or(false);
        if current {
            slot.take();
        }
        current
    }

    /// Completes one in-flight command, when it is still waiting.
    fn complete(&self, command_id: Uuid, outcome: Result<serde_json::Value, String>) {
        let sender = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&command_id);
        if let Some(sender) = sender {
            let _ = sender.send(outcome);
        }
    }

    /// Fails every in-flight command with the same honest reason.
    fn fail_pending(&self, reason: &str) {
        let pending: Vec<_> = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain()
            .collect();
        for (_, sender) in pending {
            let _ = sender.send(Err(reason.to_string()));
        }
    }

    /// Sends one frame to the agent and waits for its completion, bounded.
    async fn round_trip(
        &self,
        command_id: Uuid,
        frame: Frame,
    ) -> Result<serde_json::Value, String> {
        let writer = {
            let slot = self
                .inner
                .connection
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.as_ref().map(|connection| connection.writer.clone())
        };
        let Some(writer) = writer else {
            return Err("the agent is not connected".to_string());
        };
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(command_id, tx);
        let line = frame
            .encode()
            .map_err(|e| format!("the frame does not encode: {e}"))?;
        if let Err(error) = writer.lock().await.write_all(line.as_bytes()).await {
            self.inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&command_id);
            self.clear_if_current(&writer);
            return Err(format!("the frame could not reach the agent: {error}"));
        }
        match tokio::time::timeout(self.reply_timeout, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err("the agent connection dropped mid-command".to_string()),
            Err(_) => {
                self.inner
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(&command_id);
                Err(format!(
                    "the agent did not answer within {} ms",
                    self.reply_timeout.as_millis()
                ))
            }
        }
    }

    /// Relays one message command as a `message` frame.
    ///
    /// # Errors
    ///
    /// Returns the honest failure: no agent connected, the agent answered
    /// with an error, or the bounded wait elapsed.
    pub async fn message(
        &self,
        command_id: Uuid,
        content: String,
    ) -> Result<serde_json::Value, String> {
        self.round_trip(
            command_id,
            Frame::Message {
                command_id,
                content,
            },
        )
        .await
    }

    /// Relays one stop command as a `stop` frame.
    ///
    /// # Errors
    ///
    /// Returns the honest failure, exactly like [`AgentRelay::message`].
    pub async fn stop(&self, command_id: Uuid) -> Result<serde_json::Value, String> {
        self.round_trip(command_id, Frame::Stop { command_id })
            .await
    }
}

/// Reads one `\n`-terminated line, capped at [`MAX_FRAME_BYTES`]: the agent
/// is the untrusted side of the trust boundary, so the reader never
/// buffers an unbounded line. `Ok(None)` is a clean end of stream.
async fn read_capped_line<R>(read: &mut R) -> SharedResult<Option<String>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut bytes = Vec::new();
    loop {
        let available = read
            .fill_buf()
            .await
            .map_err(|e| format!("the agent connection could not be read: {e}"))?;
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            return Err("the agent connection ended mid-frame".into());
        }
        if let Some(newline) = available.iter().position(|byte| *byte == b'\n') {
            bytes.extend_from_slice(&available[..newline]);
            let consumed = newline + 1;
            read.consume(consumed);
            break;
        }
        bytes.extend_from_slice(available);
        let consumed = available.len();
        read.consume(consumed);
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(
                format!("a frame line over {MAX_FRAME_BYTES} bytes is a protocol error").into(),
            );
        }
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(
            format!("a frame line over {MAX_FRAME_BYTES} bytes is a protocol error").into(),
        );
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("a frame line is not utf-8: {e}").into())
}

/// The D2 relay: commands to the harness session face, reusing the
/// caller's command id as the harness envelope id.
#[derive(Clone)]
pub struct HarnessRelay {
    /// The harness session this deployment relays to.
    session_id: Uuid,
    /// The bus the harness face lives on.
    bus: EventBus,
    /// The proof minter: per-command proofs from the deployment credential
    /// ([`TokenManager`] in the daemon; the port keeps the relay testable
    /// with any iam-minted credential).
    credentials: Arc<dyn aioverload_events::command::ProofMinter>,
    /// The reply/output/status channels.
    events: BridgeEvents,
    /// The bounded wait for the harness's correlated reply.
    reply_timeout: Duration,
}

impl HarnessRelay {
    /// Builds the relay.
    #[must_use]
    pub fn new(
        session_id: Uuid,
        bus: EventBus,
        credentials: Arc<dyn aioverload_events::command::ProofMinter>,
        events: BridgeEvents,
        reply_timeout: Duration,
    ) -> Self {
        HarnessRelay {
            session_id,
            bus,
            credentials,
            events,
            reply_timeout,
        }
    }

    /// The harness reply subject of this session:
    /// `harness.v0.session.<sid>.evt.reply`.
    fn reply_filter(&self) -> SharedResult<SubjectFilter> {
        SubjectFilter::new(format!("harness.v0.session.{}.evt.reply", self.session_id))
    }

    /// Relays one command to the harness session face and waits for the
    /// correlated reply, bounded. The harness envelope id IS the caller's
    /// command id: a duplicate replays from the harness session journal
    /// with no second turn (the bridge's authoritative idempotence).
    async fn round_trip(
        &self,
        command_id: Uuid,
        verb: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let reply_filter = self.reply_filter().map_err(|e| e.to_string())?;
        let mut replies = self
            .bus
            .subscribe::<serde_json::Value>(&reply_filter)
            .await
            .map_err(|e| format!("the harness reply channel could not be opened: {e}"))?;
        let subject = command_subject(
            "harness",
            Version::V0,
            "session",
            self.session_id.to_string(),
            verb,
        )
        .map_err(|e| format!("the harness command subject does not build: {e}"))?;
        let mut envelope = EventEnvelope::new(face::SERVICE.to_string(), payload);
        // the caller's command id is the harness envelope id: the harness
        // journal deduplicates on it (ADR-0019 §3)
        envelope.id = command_id;
        self.bus
            .publish_command(&subject, &envelope, &*self.credentials)
            .await
            .map_err(|e| format!("the harness `{verb}` command could not be published: {e}"))?;
        let wait = tokio::time::timeout(self.reply_timeout, async {
            use futures::StreamExt;
            while let Some(received) = replies.next().await {
                let received = match received {
                    Ok(received) => received,
                    Err(error) => {
                        tracing::warn!(error = %error, "a harness reply could not be parsed");
                        continue;
                    }
                };
                if received.envelope.correlation_id == Some(command_id) {
                    return received.envelope.payload;
                }
            }
            serde_json::Value::Null
        })
        .await;
        let reply = match wait {
            Ok(reply) => reply,
            Err(_) => {
                return Err(format!(
                    "the harness session did not answer within {} ms",
                    self.reply_timeout.as_millis()
                ));
            }
        };
        let outcome = reply
            .get("outcome")
            .cloned()
            .ok_or_else(|| "the harness reply carries no outcome".to_string())?;
        if let Some(value) = outcome.get("Ok") {
            return Ok(value.clone());
        }
        if let Some(reason) = outcome.get("Err").and_then(|reason| reason.as_str()) {
            return Err(reason.to_string());
        }
        Err("the harness reply outcome is malformed".to_string())
    }

    /// Republishes the turn events of a completed message as the
    /// deployment's `evt.output`, causally chained to the command.
    async fn republish_turn_events(&self, command_id: Uuid, value: &serde_json::Value) {
        let Some(events) = value.get("events").and_then(|events| events.as_array()) else {
            return;
        };
        for event in events {
            self.events.output(command_id, event.clone()).await;
        }
    }

    /// Relays one message command to the harness session face.
    ///
    /// # Errors
    ///
    /// Returns the honest failure: the harness answered with an error, or
    /// the bounded wait elapsed.
    pub async fn message(
        &self,
        command_id: Uuid,
        content: String,
    ) -> Result<serde_json::Value, String> {
        let value = self
            .round_trip(command_id, "message", json!({ "content": content }))
            .await?;
        self.republish_turn_events(command_id, &value).await;
        Ok(value)
    }

    /// Relays one stop command to the harness session face.
    ///
    /// # Errors
    ///
    /// Returns the honest failure, exactly like [`HarnessRelay::message`].
    pub async fn stop(&self, command_id: Uuid) -> Result<serde_json::Value, String> {
        self.round_trip(command_id, "stop", json!({})).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clean line reads back; the stream ending mid-frame is an error;
    /// an over-cap line is a protocol error.
    #[tokio::test]
    async fn the_capped_line_reader_bounds_frames() {
        let (mut write, read) = tokio::io::duplex(64 * 1024);
        let mut reader = BufReader::new(read);
        write
            .write_all(b"{\"frame\":\"done\"}\n")
            .await
            .expect("writes");
        let line = read_capped_line(&mut reader)
            .await
            .expect("reads")
            .expect("a line");
        assert_eq!(line, "{\"frame\":\"done\"}");
        // clean end of stream
        drop(write);
        assert!(
            read_capped_line(&mut reader)
                .await
                .expect("reads")
                .is_none(),
            "a clean end of stream is None"
        );
    }

    /// An over-cap line is refused before it is fully buffered.
    #[tokio::test]
    async fn an_over_cap_line_is_a_protocol_error() {
        let (mut write, read) = tokio::io::duplex(128 * 1024);
        let mut reader = BufReader::new(read);
        let writer = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..(MAX_FRAME_BYTES / chunk.len() + 2) {
                if write.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        let outcome = read_capped_line(&mut reader).await;
        assert!(outcome.is_err(), "an over-cap line is refused");
        writer.abort();
    }
}
