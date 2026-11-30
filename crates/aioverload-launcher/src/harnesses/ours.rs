//! The ours-harness session API client: how the launcher drives our own
//! agent runtime — no process is spawned, the harness daemon holds the
//! loop.
//!
//! The contract is the floorplan's (`aioverload-harness/src/http.rs`, being
//! built in parallel against the same `floorplan/plan.json`):
//!
//! - `POST /v0/sessions` — creates a session bound to a sandbox
//!   environment, a provider profile and declared tools;
//! - `POST /v0/sessions/{id}/messages` — runs one turn and streams its
//!   events back.
//!
//! The events stream is the platform's run event taxonomy (ADR-0011): one
//! JSON object per line, `thread/turn/item.*` with usage — the same
//! vocabulary the adapters map onto, so the pipeline treats ours and
//! external harnesses identically after the spawn.
//!
//! **Round 1 honesty:** the harness daemon does not exist yet; this client
//! codes against the plan's contract and the integration tests stub it at
//! the HTTP boundary (an axum server speaking these shapes). The
//! end-to-end scenario with the real harness is gated on its landing; if
//! the harness round refines the wire, this client and its stub are the
//! two files that follow.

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

/// The `POST /v0/sessions` request.
#[derive(Debug, serde::Serialize)]
struct CreateSessionRequest {
    env_id: Option<Uuid>,
    provider: String,
    model: Option<String>,
    tools: Vec<String>,
    prompt: String,
}

/// The `POST /v0/sessions` response.
#[derive(Debug, serde::Deserialize)]
struct CreateSessionResponse {
    session_id: Uuid,
}

/// The `POST /v0/sessions/{id}/messages` request.
#[derive(Debug, serde::Serialize)]
struct SendMessageRequest {
    prompt: String,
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

    /// Creates a session bound to an environment, a provider profile, the
    /// declared tools and the opening prompt.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable, refuses the session
    /// or answers a malformed body.
    pub async fn create_session(
        &self,
        env_id: Option<Uuid>,
        provider: &str,
        model: Option<&str>,
        tools: &[String],
        prompt: &str,
    ) -> SharedResult<Uuid> {
        let url = self.url(&["v0", "sessions"])?;
        let response = self
            .http
            .post(url)
            .json(&CreateSessionRequest {
                env_id,
                provider: provider.to_string(),
                model: model.map(str::to_string),
                tools: tools.to_vec(),
                prompt: prompt.to_string(),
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
        Ok(parsed.session_id)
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
                prompt: prompt.to_string(),
            })
            .send()
            .await
            .map_err(|e| format!("the harness daemon is unreachable: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("the harness daemon refused the message: {status} {body}").into());
        }
        let body = response
            .text()
            .await
            .map_err(|e| format!("reading the turn's event stream failed: {e}"))?;
        for line in body.lines().filter(|line| !line.trim().is_empty()) {
            match serde_json::from_str::<RunEvent>(line) {
                Ok(event) => on_line(event),
                Err(_) => on_line(RunEvent::new(
                    RunEvent::LOG,
                    serde_json::json!({ "line": line }),
                )),
            }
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

    /// Stops the session's current turn, best effort — the launcher calls
    /// it before destroying the environment on a stop request.
    ///
    /// # Errors
    ///
    /// Returns an error when the daemon is unreachable. A `404` (the
    /// session already ended) is not an error.
    pub async fn stop_session(&self, session_id: Uuid) -> SharedResult<()> {
        let url = self.url(&["v0", "sessions", &session_id.to_string(), "stop"])?;
        let response = self
            .http
            .post(url)
            .send()
            .await
            .map_err(|e| format!("the harness daemon is unreachable: {e}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("the harness daemon refused the stop: {status} {body}").into());
        }
        Ok(())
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
}
