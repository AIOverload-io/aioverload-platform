//! The sandbox command port behind the guarded HTTP face (ADR-0039 §4, §5):
//! co-located `api`+`worker` calls [`LocalSandbox`] in process over the
//! existing [`ops`] journal and Docker orchestrator; a split `app-api` uses
//! [`WorkerSandbox`] so the API process never dials the container engine.
//!
//! [`WorkerSandbox`] routes non-secret create, idempotent exec, file copies,
//! destroy and single-env reads through the existing guarded, journaled
//! sandbox NATS command face ([`CommandClient`], minting a per-call IAM
//! proof from the caller's in-memory bearer — the bearer never crosses
//! JetStream). The three documented synchronous HTTP exceptions — a
//! secret-bearing bridge manifest, a streaming NDJSON exec
//! (`command_id: None`), and the org-admin environment list — forward over
//! HTTP to the private `app-worker` face (`sandbox.worker_url`), failing
//! closed with `503` **before any side effect** when no worker URL is
//! configured. A manifest carrying bridge secrets is never serialized onto
//! JetStream.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::{Stream, StreamExt};
use uuid::Uuid;

use crate::bootstrap::SERVICE;
use crate::client::{CommandClient, IamProofMinter};
use crate::commands::CommandFile;
use crate::events::EnvEvents;
use crate::exec::{ExecEvent, WorkspaceFile};
use crate::http::{
    ApiError, CopyDirection, CopyFilesRequest, CopyFilesResponse, ExecRequest, FilePayload,
    map_error,
};
use crate::manifest::Manifest;
use crate::ops::{self, OpOutcome};
use crate::orchestrator::{EnvRecord, EnvSummary, Orchestrator};
use crate::runtime::RuntimeBackend;
use crate::store::Store;
use crate::toolsets::ToolsetEntry;

/// Default bound on one split `app-api` → `app-worker` command reply.
pub const DEFAULT_WORKER_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// A boxed, sendable future for the object-safe sandbox port.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The streamed NDJSON exec events of one running (or replayed) command.
pub type ExecEventStream = Pin<Box<dyn Stream<Item = ExecEvent> + Send>>;

/// The caller-context sandbox operations behind the guarded `/v0/envs`
/// routes. Every caller token arrives already verified by the hosting HTTP
/// guard and is used only to mint per-call IAM proofs or forward the HTTP
/// exception — never persisted.
pub trait SandboxCommandPort: Send + Sync {
    /// Creates (or gets) an environment.
    fn create_env<'a>(
        &'a self,
        caller_token: &'a str,
        caller_id: Uuid,
        manifest: &'a Manifest,
        env_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<OpOutcome<EnvRecord>, ApiError>>;

    /// Lists every environment (org-admin HTTP exception when split).
    fn list_envs<'a>(
        &'a self,
        caller_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EnvSummary>, ApiError>>;

    /// Reads one environment.
    fn read_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
    ) -> BoxFuture<'a, Result<EnvRecord, ApiError>>;

    /// Destroys an environment.
    fn destroy_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        command_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<(), ApiError>>;

    /// Executes a command, streaming its NDJSON events.
    fn exec_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        request: ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, ApiError>>;

    /// Copies files into or out of the workspace.
    fn copy_files<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        request: CopyFilesRequest,
    ) -> BoxFuture<'a, Result<CopyFilesResponse, ApiError>>;
}

/// The co-located sandbox port: runs the existing journaled [`ops`] layer
/// and Docker orchestrator directly in the `api`+`worker` process.
pub struct LocalSandbox {
    /// The backend-neutral runtime for reads and the toolset catalog.
    pub runtime: Arc<dyn RuntimeBackend>,
    /// The Docker orchestrator driving idempotent and streaming operations.
    pub orchestrator: Orchestrator,
    /// The lifecycle publisher.
    pub events: EnvEvents,
    /// The durable get-or-create and command journal.
    pub store: Store,
}

impl SandboxCommandPort for LocalSandbox {
    fn create_env<'a>(
        &'a self,
        _caller_token: &'a str,
        caller_id: Uuid,
        manifest: &'a Manifest,
        env_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<OpOutcome<EnvRecord>, ApiError>> {
        Box::pin(async move {
            let outcome =
                ops::create_env(&self.store, &self.orchestrator, manifest, caller_id, env_id)
                    .await
                    .map_err(ApiError::from)?;
            let executed = outcome.was_executed();
            let record = outcome.into_inner();
            if executed {
                self.events.created(&record).await;
                self.events.ready(&record).await;
                Ok(OpOutcome::Executed(record))
            } else {
                Ok(OpOutcome::Replayed(record))
            }
        })
    }

    fn list_envs<'a>(
        &'a self,
        _caller_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EnvSummary>, ApiError>> {
        Box::pin(async move { self.runtime.list_envs().await.map_err(map_error) })
    }

    fn read_env<'a>(
        &'a self,
        _caller_token: &'a str,
        env_id: Uuid,
    ) -> BoxFuture<'a, Result<EnvRecord, ApiError>> {
        Box::pin(async move { self.runtime.inspect_env(env_id).await.map_err(map_error) })
    }

    fn destroy_env<'a>(
        &'a self,
        _caller_token: &'a str,
        env_id: Uuid,
        command_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let outcome = ops::destroy(&self.store, &self.orchestrator, env_id, command_id)
                .await
                .map_err(ApiError::from)?;
            if outcome.was_executed() {
                self.events.destroyed(env_id, "destroyed by the API").await;
            }
            Ok(())
        })
    }

    fn exec_env<'a>(
        &'a self,
        _caller_token: &'a str,
        env_id: Uuid,
        request: ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, ApiError>> {
        Box::pin(async move {
            if request.cmd.is_empty() {
                return Err(ApiError::Internal("the command must not be empty".into()));
            }
            let (sender, receiver) = tokio::sync::mpsc::channel::<ExecEvent>(64);
            let Some(command_id) = request.command_id else {
                let container = self
                    .orchestrator
                    .primary_container(env_id)
                    .await
                    .map_err(map_error)?;
                let runner = self.orchestrator.exec().clone();
                let working_dir = request
                    .working_dir
                    .unwrap_or_else(|| crate::orchestrator::WORKSPACE_PATH.to_string());
                tokio::spawn(async move {
                    if let Err(error) = runner
                        .run(&container, request.cmd, Some(&working_dir), sender.clone())
                        .await
                    {
                        aioverload_shared::tracing::warn!(error = %error, "the exec stream failed mid-flight");
                        let _ = sender.send(ExecEvent::Exit { code: -1 }).await;
                    }
                });
                return Ok(receiver_stream(receiver));
            };
            match ops::begin_exec(
                &self.store,
                &self.orchestrator,
                env_id,
                command_id,
                request.cmd,
                request.working_dir,
            )
            .await
            .map_err(ApiError::from)?
            {
                ops::ExecPlan::Replay(outcome) => {
                    tokio::spawn(async move {
                        emit_outcome(&outcome, &sender).await;
                    });
                }
                ops::ExecPlan::Fresh(fresh) => {
                    tokio::spawn(async move {
                        if let Err(error) = ops::run_fresh(fresh, Some(sender.clone())).await {
                            aioverload_shared::tracing::warn!(error = %error, "the idempotent exec failed mid-flight");
                            let _ = sender.send(ExecEvent::Exit { code: -1 }).await;
                        }
                    });
                }
            }
            Ok(receiver_stream(receiver))
        })
    }

    fn copy_files<'a>(
        &'a self,
        _caller_token: &'a str,
        env_id: Uuid,
        request: CopyFilesRequest,
    ) -> BoxFuture<'a, Result<CopyFilesResponse, ApiError>> {
        Box::pin(async move {
            match request.direction {
                CopyDirection::In => {
                    let mut files = Vec::with_capacity(request.files.len());
                    for file in &request.files {
                        let contents = BASE64.decode(&file.content_base64).map_err(|e| {
                            ApiError::Internal(format!("invalid base64 for `{}`: {e}", file.path))
                        })?;
                        files.push(WorkspaceFile {
                            path: file.path.clone(),
                            contents,
                        });
                    }
                    let copied = match request.command_id {
                        Some(command_id) => {
                            ops::copy_in(&self.store, &self.orchestrator, env_id, command_id, files)
                                .await
                                .map_err(ApiError::from)?
                                .into_inner()
                        }
                        None => {
                            let container = self
                                .orchestrator
                                .primary_container(env_id)
                                .await
                                .map_err(map_error)?;
                            self.orchestrator
                                .exec()
                                .copy_in(&container, files)
                                .await
                                .map_err(map_error)?
                        }
                    };
                    Ok(CopyFilesResponse {
                        copied: Some(copied),
                        files: Vec::new(),
                    })
                }
                CopyDirection::Out => {
                    let files = match request.command_id {
                        Some(command_id) => ops::copy_out(
                            &self.store,
                            &self.orchestrator,
                            env_id,
                            command_id,
                            request.paths,
                        )
                        .await
                        .map_err(ApiError::from)?
                        .into_inner(),
                        None => {
                            let container = self
                                .orchestrator
                                .primary_container(env_id)
                                .await
                                .map_err(map_error)?;
                            self.orchestrator
                                .exec()
                                .copy_out(&container, request.paths)
                                .await
                                .map_err(map_error)?
                        }
                    };
                    Ok(CopyFilesResponse {
                        copied: None,
                        files: files
                            .into_iter()
                            .map(|file| FilePayload {
                                path: file.path,
                                content_base64: BASE64.encode(file.contents),
                            })
                            .collect(),
                    })
                }
            }
        })
    }
}

/// The split `app-api` sandbox port: hands runtime effects to `app-worker`
/// over the guarded sandbox command face, with private HTTP forwarding for
/// the documented synchronous/streaming exceptions. Holds no Docker client.
pub struct WorkerSandbox {
    /// The event bus carrying the guarded sandbox command face.
    pub bus: aioverload_events::EventBus,
    /// The IAM base URL minting per-call command proofs.
    pub iam_url: String,
    /// The private `app-worker` HTTP base URL for the synchronous
    /// exceptions (secret-bearing manifests, streaming exec, admin list).
    pub worker_url: Option<String>,
    /// The bounded wait for one command reply.
    pub timeout: Duration,
    /// The static toolset catalog (no engine dial needed to list it).
    pub toolsets: Vec<ToolsetEntry>,
}

impl WorkerSandbox {
    fn nats_client(&self, caller_token: &str) -> Result<CommandClient, ApiError> {
        let minter = IamProofMinter::new(&self.iam_url, caller_token)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok(CommandClient::new(self.bus.clone(), Arc::new(minter))
            .with_source(SERVICE)
            .with_timeout(self.timeout))
    }

    fn worker_base(&self, reason: &str) -> Result<&str, ApiError> {
        self.worker_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .ok_or_else(|| {
                ApiError::Unavailable(format!(
                    "sandbox.worker_url is not configured on app-api for {reason}"
                ))
            })
    }

    async fn worker_send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, ApiError> {
        let response = request
            .send()
            .await
            .map_err(|e| ApiError::Internal(format!("the sandbox worker is unreachable: {e}")))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let body = response.text().await.unwrap_or_default();
        let message = serde_json::from_str::<crate::http::ErrorDto>(&body)
            .map(|error| error.error)
            .unwrap_or(body);
        Err(classify_status(status.as_u16(), message))
    }
}

impl SandboxCommandPort for WorkerSandbox {
    fn create_env<'a>(
        &'a self,
        caller_token: &'a str,
        _caller_id: Uuid,
        manifest: &'a Manifest,
        env_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<OpOutcome<EnvRecord>, ApiError>> {
        Box::pin(async move {
            // Validate before any network or broker side effect.
            manifest
                .validate()
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            if manifest.carries_secrets() {
                // Secret-bearing bridge manifests NEVER enter JetStream:
                // resolve the private worker HTTP endpoint first (failing
                // closed before any side effect when unset), then compose
                // over the documented synchronous HTTP exception.
                let base = self.worker_base("composing a secret-bearing bridge manifest")?;
                let mut url = reqwest::Url::parse(base)
                    .map_err(|e| ApiError::Internal(format!("invalid sandbox.worker_url: {e}")))?;
                url.path_segments_mut()
                    .map_err(|_| ApiError::Internal("invalid sandbox.worker_url".into()))?
                    .extend(["v0", "envs"]);
                if let Some(env_id) = env_id {
                    url.query_pairs_mut()
                        .append_pair("env_id", &env_id.to_string());
                }
                let response = self
                    .worker_send(
                        reqwest::Client::new()
                            .post(url)
                            .bearer_auth(caller_token)
                            .json(manifest),
                    )
                    .await?;
                let created = response.status() == reqwest::StatusCode::CREATED;
                let record: EnvRecord = response.json().await.map_err(|e| {
                    ApiError::Internal(format!("malformed worker create response: {e}"))
                })?;
                return Ok(if created {
                    OpOutcome::Executed(record)
                } else {
                    OpOutcome::Replayed(record)
                });
            }
            let env_id = env_id.unwrap_or_else(Uuid::now_v7);
            self.nats_client(caller_token)?
                .create_env(env_id, Uuid::now_v7(), manifest)
                .await
                .map_err(|e| classify_message(&e.to_string()))
        })
    }

    fn list_envs<'a>(
        &'a self,
        caller_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EnvSummary>, ApiError>> {
        Box::pin(async move {
            let base = self.worker_base("listing environments")?;
            let url = format!("{}/v0/envs", base.trim_end_matches('/'));
            let response = self
                .worker_send(reqwest::Client::new().get(url).bearer_auth(caller_token))
                .await?;
            response
                .json()
                .await
                .map_err(|e| ApiError::Internal(format!("malformed worker list response: {e}")))
        })
    }

    fn read_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
    ) -> BoxFuture<'a, Result<EnvRecord, ApiError>> {
        Box::pin(async move {
            self.nats_client(caller_token)?
                .inspect_env(env_id, Uuid::now_v7())
                .await
                .map_err(|e| classify_message(&e.to_string()))
        })
    }

    fn destroy_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        command_id: Option<Uuid>,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            self.nats_client(caller_token)?
                .destroy_env(env_id, command_id.unwrap_or_else(Uuid::now_v7))
                .await
                .map_err(|e| classify_message(&e.to_string()))
        })
    }

    fn exec_env<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        request: ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, ApiError>> {
        Box::pin(async move {
            if request.cmd.is_empty() {
                return Err(ApiError::Internal("the command must not be empty".into()));
            }
            if let Some(command_id) = request.command_id {
                let outcome = self
                    .nats_client(caller_token)?
                    .exec(env_id, command_id, request.cmd, request.working_dir)
                    .await
                    .map_err(|e| classify_message(&e.to_string()))?;
                let mut events = Vec::with_capacity(3);
                if !outcome.stdout.is_empty() {
                    events.push(ExecEvent::Stdout {
                        text: String::from_utf8_lossy(&outcome.stdout).into_owned(),
                    });
                }
                if !outcome.stderr.is_empty() {
                    events.push(ExecEvent::Stderr {
                        text: String::from_utf8_lossy(&outcome.stderr).into_owned(),
                    });
                }
                events.push(ExecEvent::Exit {
                    code: outcome.exit_code,
                });
                let stream: ExecEventStream = Box::pin(futures::stream::iter(events));
                return Ok(stream);
            }
            // A long-lived NDJSON stream is not a bounded command: forward
            // it over the documented streaming HTTP exception and relay the
            // worker's NDJSON chunks verbatim as they arrive.
            let base = self.worker_base("streaming exec")?;
            let url = format!("{}/v0/envs/{env_id}/exec", base.trim_end_matches('/'));
            let response = self
                .worker_send(
                    reqwest::Client::new()
                        .post(url)
                        .bearer_auth(caller_token)
                        .json(&request),
                )
                .await?;
            Ok(ndjson_bytes_stream(response.bytes_stream()))
        })
    }

    fn copy_files<'a>(
        &'a self,
        caller_token: &'a str,
        env_id: Uuid,
        request: CopyFilesRequest,
    ) -> BoxFuture<'a, Result<CopyFilesResponse, ApiError>> {
        Box::pin(async move {
            let client = self.nats_client(caller_token)?;
            let command_id = request.command_id.unwrap_or_else(Uuid::now_v7);
            match request.direction {
                CopyDirection::In => {
                    let files: Vec<CommandFile> = request
                        .files
                        .into_iter()
                        .map(|file| CommandFile {
                            path: file.path,
                            content_base64: file.content_base64,
                        })
                        .collect();
                    let copied = client
                        .copy_in(env_id, command_id, files)
                        .await
                        .map_err(|e| classify_message(&e.to_string()))?;
                    Ok(CopyFilesResponse {
                        copied: Some(copied),
                        files: Vec::new(),
                    })
                }
                CopyDirection::Out => {
                    let files = client
                        .copy_out(env_id, command_id, request.paths)
                        .await
                        .map_err(|e| classify_message(&e.to_string()))?;
                    Ok(CopyFilesResponse {
                        copied: None,
                        files: files
                            .into_iter()
                            .map(|file| FilePayload {
                                path: file.path,
                                content_base64: file.content_base64,
                            })
                            .collect(),
                    })
                }
            }
        })
    }
}

async fn emit_outcome(
    outcome: &crate::exec::ExecOutcome,
    sender: &tokio::sync::mpsc::Sender<ExecEvent>,
) {
    if !outcome.stdout.is_empty() {
        let _ = sender
            .send(ExecEvent::Stdout {
                text: String::from_utf8_lossy(&outcome.stdout).into_owned(),
            })
            .await;
    }
    if !outcome.stderr.is_empty() {
        let _ = sender
            .send(ExecEvent::Stderr {
                text: String::from_utf8_lossy(&outcome.stderr).into_owned(),
            })
            .await;
    }
    let _ = sender
        .send(ExecEvent::Exit {
            code: outcome.exit_code,
        })
        .await;
}

fn receiver_stream(receiver: tokio::sync::mpsc::Receiver<ExecEvent>) -> ExecEventStream {
    Box::pin(futures::stream::unfold(
        receiver,
        |mut receiver| async move { receiver.recv().await.map(|event| (event, receiver)) },
    ))
}

/// Decodes the worker's NDJSON byte stream incrementally, buffering raw
/// bytes until a full line arrives (so multibyte UTF-8 split across chunks
/// decodes intact) and ending with an `exit` event if the stream breaks
/// mid-command.
fn ndjson_bytes_stream(
    bytes: impl Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
) -> ExecEventStream {
    struct State {
        inner: Pin<Box<dyn Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>,
        buffer: Vec<u8>,
        ended: bool,
    }
    Box::pin(futures::stream::unfold(
        State {
            inner: Box::pin(bytes),
            buffer: Vec::new(),
            ended: false,
        },
        |mut state| async move {
            loop {
                if let Some(newline) = state.buffer.iter().position(|&b| b == b'\n') {
                    let mut line: Vec<u8> = state.buffer.drain(..=newline).collect();
                    while matches!(line.last(), Some(b'\n' | b'\r')) {
                        line.pop();
                    }
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    let event = std::str::from_utf8(&line)
                        .ok()
                        .and_then(|text| serde_json::from_str::<ExecEvent>(text).ok())
                        .unwrap_or_else(|| ExecEvent::Stderr {
                            text: format!(
                                "unparsable exec stream line: {}",
                                String::from_utf8_lossy(&line)
                            ),
                        });
                    return Some((event, state));
                }
                if state.ended {
                    return None;
                }
                match state.inner.as_mut().next().await {
                    Some(Ok(chunk)) => {
                        state.buffer.extend_from_slice(&chunk);
                    }
                    Some(Err(error)) => {
                        state.ended = true;
                        return Some((
                            ExecEvent::Stderr {
                                text: format!("the worker exec stream failed: {error}"),
                            },
                            state,
                        ));
                    }
                    None => {
                        state.ended = true;
                        let rest = std::mem::take(&mut state.buffer);
                        if rest.iter().all(u8::is_ascii_whitespace) {
                            return None;
                        }
                        let event = std::str::from_utf8(&rest)
                            .ok()
                            .and_then(|text| serde_json::from_str::<ExecEvent>(text.trim()).ok())
                            .unwrap_or(ExecEvent::Exit { code: -1 });
                        return Some((event, state));
                    }
                }
            }
        },
    ))
}

fn classify_status(status: u16, message: String) -> ApiError {
    match status {
        401 => ApiError::Unauthorized(message),
        403 => ApiError::Forbidden(message),
        404 => ApiError::NotFound(message),
        409 => ApiError::Conflict(message),
        503 => ApiError::Unavailable(message),
        _ => classify_message(&message),
    }
}

fn classify_message(message: &str) -> ApiError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("no such environment") || lower.contains("returned 404") {
        ApiError::NotFound(message.to_string())
    } else if lower.contains("conflict")
        || lower.contains("already exists")
        || lower.contains("in flight")
        || lower.contains("in progress")
        || lower.contains("another instance")
    {
        ApiError::Conflict(message.to_string())
    } else {
        ApiError::Internal(message.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn ndjson_stream_decodes_multibyte_utf8_split_across_chunks() {
        let chunks = vec![
            Ok(bytes::Bytes::from_static(
                b"{\"type\":\"stdout\",\"text\":\"caf\xc3",
            )),
            Ok(bytes::Bytes::from_static(
                b"\xa9\"}\n{\"type\":\"exit\",\"code\":0}\n",
            )),
        ];
        let events: Vec<ExecEvent> = ndjson_bytes_stream(futures::stream::iter(chunks))
            .collect()
            .await;
        assert_eq!(
            events,
            vec![
                ExecEvent::Stdout {
                    text: "café".to_string(),
                },
                ExecEvent::Exit { code: 0 },
            ]
        );
    }

    #[test]
    fn classify_status_preserves_worker_status_codes() {
        for (status, expected) in [
            (401_u16, axum::http::StatusCode::UNAUTHORIZED),
            (403, axum::http::StatusCode::FORBIDDEN),
            (404, axum::http::StatusCode::NOT_FOUND),
            (409, axum::http::StatusCode::CONFLICT),
            (503, axum::http::StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let response = classify_status(status, "worker refusal".to_string()).into_response();
            assert_eq!(response.status(), expected, "status {status}");
        }
    }
}
