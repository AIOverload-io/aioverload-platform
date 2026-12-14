//! The ours-harness session API client: how the launcher drives our own
//! agent runtime — no process is spawned, the harness daemon holds the
//! loop.
//!
//! The contract is the harness repo's landed session API
//! (`aioverload-harness/src/http.rs`):
//!
//! - `POST /v0/sessions` — creates a session bound to a sandbox
//!   environment, a provider profile, a model and declared tools; the
//!   answer is the session record, its `id` is the session;
//! - `POST /v0/sessions/{id}/messages` — runs one turn over one user
//!   message (`content`) and streams its events back;
//! - `POST /v0/sessions/{id}/stop` — cancels the session's running turn;
//!   the stop surface belongs to the harness, the launcher only calls it
//!   (the graceful half of a run stop, before the environment destroy).
//!
//! The events stream is the platform's run event taxonomy (ADR-0011): one
//! JSON object per line — `message`, `tool_call`/`tool_result`,
//! `agent_message`, the closing `exit` — the same vocabulary the
//! adapters map onto, so the pipeline treats ours and external harnesses
//! identically after the spawn.
//!
//! The integration test drives the real harness daemon in process behind
//! this client (`tests/integrated.rs`); the round-1 stub of the session
//! API still serves the guard suite at the HTTP boundary.

use uuid::Uuid;

use aioverload_shared::SharedResult;
use base64::Engine;

use crate::state::RunEvent;

/// The ours-harness session API client.
#[derive(Debug, Clone)]
pub struct HarnessApiClient {
    base: reqwest::Url,
    http: reqwest::Client,
    /// The delegated agent token the harness authenticates with — the
    /// launch pipeline mints it for exactly this purpose.
    bearer: String,
}

/// The `POST /v0/sessions` request — the harness daemon's
/// `CreateSessionRequest`, field for field.
#[derive(Debug, serde::Serialize)]
struct CreateSessionRequest {
    provider_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    system_prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    env_id: Option<Uuid>,
    #[serde(default)]
    tools: Vec<String>,
}

/// The `POST /v0/sessions` response: the created session record; its `id`
/// is the session.
#[derive(Debug, serde::Deserialize)]
struct CreateSessionResponse {
    id: Uuid,
}

/// The `POST /v0/sessions/{id}/messages` request.
#[derive(Debug, serde::Serialize)]
struct SendMessageRequest {
    content: String,
}

/// The `POST /v0/sessions/{id}/stop` response — the harness daemon's
/// `StopResponse`, mirrored field for field.
#[derive(Debug, serde::Deserialize)]
struct StopResponse {
    stopped: bool,
}

/// The harness's answer to a session stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStop {
    /// A running turn was found and cancelled.
    Stopped,
    /// The session exists but no turn runs.
    NoActiveTurn,
    /// The harness knows no such session.
    UnknownSession,
}

/// One streamed session-event line in the harness daemon's envelope: the
/// event id with the kind-tagged payload inside `data` (the taxonomy
/// carries the kind with its payload, the envelope wraps both).
#[derive(Debug, serde::Deserialize)]
struct SessionEventWire {
    data: SessionEventDataWire,
}

/// The kind-tagged payload of one session event.
#[derive(Debug, serde::Deserialize)]
struct SessionEventDataWire {
    kind: String,
    data: serde_json::Value,
}

/// One turn the session API ran, collected.
#[derive(Debug, Clone)]
pub struct TurnOutcome {
    /// The events of the turn, in order.
    pub events: Vec<RunEvent>,
    /// The harness's terminal error, when the turn failed transport-side.
    pub error: Option<String>,
}

impl HarnessApiClient {
    /// A client for a harness daemon at `base_url`, authenticating with the
    /// delegated agent token.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the token cannot travel
    /// in an `Authorization` header.
    pub fn new(base_url: &str, agent_token: &str) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(base_url)
            .map_err(|e| format!("invalid harness daemon URL `{base_url}`: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("invalid harness daemon URL `{base_url}`"))?
            .pop_if_empty();
        let mut headers = reqwest::header::HeaderMap::new();
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {agent_token}"))
            .map_err(|e| format!("the agent token cannot travel in a header: {e}"))?;
        headers.insert(reqwest::header::AUTHORIZATION, value);
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .map_err(|e| format!("failed to build the harness API client: {e}"))?;
        Ok(HarnessApiClient {
            base,
            http,
            bearer: agent_token.to_string(),
        })
    }

    /// The daemon base URL.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    fn url(&self, segments: &[&str]) -> SharedResult<reqwest::Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the harness daemon URL has no path segments".to_string())?
            .extend(segments.iter().copied());
        Ok(url)
    }

    /// Creates a session bound to an environment, a provider profile, a
    /// model and the declared tools. The prompt does not ride this
    /// request — it opens the turn, on the messages route.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable, refuses the session
    /// or answers a malformed body.
    pub async fn create_session(
        &self,
        env_id: Option<Uuid>,
        provider_profile: &str,
        model: Option<&str>,
        tools: &[String],
    ) -> SharedResult<Uuid> {
        let url = self.url(&["v0", "sessions"])?;
        let response = self
            .http
            .post(url)
            .json(&CreateSessionRequest {
                provider_profile: provider_profile.to_string(),
                model: model.map(str::to_string),
                system_prompt: String::new(),
                env_id,
                tools: tools.to_vec(),
            })
            .send()
            .await
            .map_err(|e| format!("the harness daemon is unreachable: {e}"))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| format!("reading the harness daemon's answer failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("the harness daemon refused the session: {status} {body}").into());
        }
        let parsed: CreateSessionResponse = serde_json::from_str(&body)
            .map_err(|e| format!("the harness daemon answered a malformed session: {e}"))?;
        Ok(parsed.id)
    }

    /// Sends the turn's prompt and streams its events back — the streaming
    /// form returns each line as it arrives.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable or refuses the
    /// message.
    pub async fn send_message_stream(
        &self,
        session_id: Uuid,
        prompt: &str,
        mut on_line: impl FnMut(RunEvent),
    ) -> SharedResult<()> {
        let url = self.url(&["v0", "sessions", &session_id.to_string(), "messages"])?;
        let response = self
            .http
            .post(url)
            .json(&SendMessageRequest {
                content: prompt.to_string(),
            })
            .send()
            .await
            .map_err(|e| format!("the harness daemon is unreachable: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("the harness daemon refused the message: {status} {body}").into());
        }
        use futures::StreamExt;
        let emit = |line: &[u8], on_line: &mut dyn FnMut(RunEvent)| -> SharedResult<()> {
            let line = std::str::from_utf8(line)
                .map_err(|e| format!("reading the turn's event stream failed: invalid UTF-8: {e}"))?
                .trim();
            if line.is_empty() {
                return Ok(());
            }
            match serde_json::from_str::<SessionEventWire>(line) {
                Ok(wire) => on_line(RunEvent::new(&wire.data.kind, wire.data.data)),
                Err(_) => on_line(RunEvent::new(
                    RunEvent::LOG,
                    serde_json::json!({ "line": line }),
                )),
            }
            Ok(())
        };
        let mut stream = response.bytes_stream();
        let mut buffer: Vec<u8> = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|e| format!("reading the turn's event stream failed: {e}"))?;
            buffer.extend_from_slice(&chunk);
            while let Some(newline) = buffer.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buffer.drain(..=newline).collect();
                emit(&line, &mut on_line)?;
            }
        }
        if !buffer.is_empty() {
            emit(&buffer, &mut on_line)?;
        }
        Ok(())
    }

    /// Sends the turn's prompt and collects its events.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable or refuses the
    /// message.
    pub async fn send_message(&self, session_id: Uuid, prompt: &str) -> SharedResult<TurnOutcome> {
        let mut events = Vec::new();
        self.send_message_stream(session_id, prompt, |event| events.push(event))
            .await?;
        Ok(TurnOutcome {
            events,
            error: None,
        })
    }

    /// Asks the daemon to stop the session's running turn — the graceful
    /// half of a run stop, called before the environment destroy. The call
    /// is bounded by `timeout`: a stop that cannot answer in time is an
    /// error, and the caller falls back to the destroy.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable, answers too late
    /// or refuses the stop; an unknown session is not an error but
    /// [`SessionStop::UnknownSession`].
    pub async fn stop_session(
        &self,
        session_id: Uuid,
        timeout: std::time::Duration,
    ) -> SharedResult<SessionStop> {
        let url = self.url(&["v0", "sessions", &session_id.to_string(), "stop"])?;
        let response = self
            .http
            .post(url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("the harness daemon is unreachable: {e}"))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(SessionStop::UnknownSession);
        }
        let body = response
            .text()
            .await
            .map_err(|e| format!("reading the harness daemon's answer failed: {e}"))?;
        if !status.is_success() {
            return Err(
                format!("the harness daemon refused the session stop: {status} {body}").into(),
            );
        }
        let parsed: StopResponse = serde_json::from_str(&body)
            .map_err(|e| format!("the harness daemon answered a malformed session stop: {e}"))?;
        Ok(if parsed.stopped {
            SessionStop::Stopped
        } else {
            SessionStop::NoActiveTurn
        })
    }

    /// The token the client authenticates with — for the audit trail's
    /// correlation, never logged raw.
    #[must_use]
    pub fn token_fingerprint(&self) -> String {
        let digest = self.bearer.as_bytes();
        // a stable, tiny fingerprint: the first bytes, base64 — enough to
        // correlate records, useless as a credential
        base64::engine::general_purpose::STANDARD.encode(&digest[..digest.len().min(6)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_needs_a_valid_url_and_token() {
        assert!(HarnessApiClient::new("http://127.0.0.1:8960", "v4.public.x").is_ok());
        assert!(HarnessApiClient::new("not a url", "v4.public.x").is_err());
        assert!(HarnessApiClient::new("http://127.0.0.1:8960", "\n bad header").is_err());
    }

    #[test]
    fn urls_join_without_double_slashes() -> SharedResult<()> {
        let client = HarnessApiClient::new("http://127.0.0.1:8960/", "tok")?;
        let url = client.url(&[
            "v0",
            "sessions",
            "00000000-0000-7000-8000-000000000000",
            "messages",
        ])?;
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:8960/v0/sessions/00000000-0000-7000-8000-000000000000/messages"
        );
        Ok(())
    }

    #[test]
    fn the_fingerprint_leaks_nothing() {
        let client =
            HarnessApiClient::new("http://127.0.0.1:8960", "v4.public.verysecrettoken").unwrap();
        let fingerprint = client.token_fingerprint();
        assert!(!fingerprint.contains("verysecret"), "{fingerprint}");
        assert!(!fingerprint.contains("v4.public"), "{fingerprint}");
    }

    /// `send_message_stream` buffers raw bytes until a full line arrives:
    /// a multibyte UTF-8 character split across chunks is never decoded
    /// lossily or emitted early, the completed line is delivered while the
    /// body is still open, and a trailing unterminated line decodes at EOF.
    #[tokio::test]
    async fn send_message_stream_yields_lines_before_the_body_ends() -> SharedResult<()> {
        use axum::response::IntoResponse;
        // "héllo 界": `é` is 2 bytes (0xc3 0xa9), `界` is 3 bytes (0xe7 0x95 0x8c).
        // Chunk 1 ends after the first byte of `界`; chunk 2 completes the
        // character and the line; chunk 3 is an unterminated line closed by EOF.
        let first_line = "{\"data\":{\"kind\":\"agent_message\",\"data\":{\"content\":\"héllo 界";
        let split_at = first_line.len() - "界".len() + 1;
        let chunk1 = bytes::Bytes::from(first_line.as_bytes()[..split_at].to_vec());
        assert_eq!(chunk1.last(), Some(&0xe7));
        let chunk2 = bytes::Bytes::from_static(b"\x95\x8c\"}}}\n");
        let chunk3 = bytes::Bytes::from_static(
            b"{\"data\":{\"kind\":\"exit\",\"data\":{\"reason\":\"answered\"}}}",
        );

        let sent_chunk1 = std::sync::Arc::new(tokio::sync::Notify::new());
        let release_chunk2 = std::sync::Arc::new(tokio::sync::Notify::new());
        let release_chunk3 = std::sync::Arc::new(tokio::sync::Notify::new());
        let (s1, r2, r3) = (
            sent_chunk1.clone(),
            release_chunk2.clone(),
            release_chunk3.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let router = axum::Router::new().route(
                "/v0/sessions/{id}/messages",
                axum::routing::post(move || {
                    let (s1, r2, r3) = (s1.clone(), r2.clone(), r3.clone());
                    async move {
                        let stream =
                            futures::stream::unfold((0, s1, r2, r3), move |(step, s1, r2, r3)| {
                                let (c1, c2, c3) = (chunk1.clone(), chunk2.clone(), chunk3.clone());
                                async move {
                                    match step {
                                        0 => {
                                            s1.notify_one();
                                            Some((Ok::<_, std::io::Error>(c1), (1, s1, r2, r3)))
                                        }
                                        1 => {
                                            r2.notified().await;
                                            Some((Ok(c2), (2, s1, r2, r3)))
                                        }
                                        2 => {
                                            r3.notified().await;
                                            Some((Ok(c3), (3, s1, r2, r3)))
                                        }
                                        _ => None,
                                    }
                                }
                            });
                        axum::body::Body::from_stream(stream).into_response()
                    }
                }),
            );
            let _ = axum::serve(listener, router).await;
        });

        let client = HarnessApiClient::new(&format!("http://{addr}"), "tok")?;
        let (seen_tx, mut seen_rx) =
            tokio::sync::mpsc::unbounded_channel::<(String, serde_json::Value)>();
        let call = tokio::spawn(async move {
            client
                .send_message_stream(Uuid::now_v7(), "hi", move |event| {
                    let _ = seen_tx.send((event.kind, event.data));
                })
                .await
        });

        sent_chunk1.notified().await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            seen_rx.try_recv().is_err(),
            "no event may be emitted while a line (and its split UTF-8 char) is incomplete"
        );

        release_chunk2.notify_one();
        let (kind, data) = tokio::time::timeout(std::time::Duration::from_secs(2), seen_rx.recv())
            .await
            .expect("the completed line arrived before the body closed")
            .expect("the agent_message event");
        assert_eq!(kind, "agent_message");
        assert_eq!(
            data["content"], "héllo 界",
            "the split UTF-8 char decoded intact"
        );
        assert!(
            seen_rx.try_recv().is_err(),
            "the exit chunk has not been released yet: delivery is incremental"
        );

        release_chunk3.notify_one();
        let (kind, data) = tokio::time::timeout(std::time::Duration::from_secs(2), seen_rx.recv())
            .await?
            .expect("the trailing unterminated line decoded at EOF");
        assert_eq!(kind, "exit");
        assert_eq!(data["reason"], "answered");
        call.await??;
        server.abort();
        Ok(())
    }
}
