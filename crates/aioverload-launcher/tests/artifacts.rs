//! The artifact lifecycle and guarded-read suite (ADR-0027 rounds 1–2):
//! every new upload carries its lifecycle metadata (A1), legacy rows stay
//! honestly NULL (A2), the guarded read route serves the owner and the
//! org-admin and denies everyone else with the decision audited (A3),
//! tombstones answer 410 and vanish from every listing (A4), single byte
//! ranges stream with exact headers (A5) — and the range path is proven
//! to ride `get_opts` + `into_stream`, never the materializing
//! `get_range`/`bytes()`, by a hooked object store that gates the second
//! chunk: a materializing handler would deadlock, a streaming one answers
//! the first bytes while the gate is closed.
//!
//! The stack is the real one (Postgres, NATS, iam in process, the guarded
//! launcher daemon); artifact rows are seeded directly through the store
//! and the `Artifacts` sink — the upload code under test is the exact
//! production path, and the full-launch upload coverage stays with the
//! adapters/workspace suites.

mod common;

use std::sync::Arc;

use aioverload_launcher::artifacts::{Artifacts, CHANGE_SET, EVENT_LOG, OUTPUT_LOG};
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::object_store::path::Path;
use common::{
    ALICE_NAME, ALICE_PASSWORD, BOB_NAME, BOB_PASSWORD, Container, Stack, TestResult, boot_stack,
    build_launcher_with_artifacts, launcher_guard, remove_container, serve_router,
};
use serde_json::{Value, json};
use sha2::Digest;
use uuid::Uuid;

/// A raw HTTP GET against a launcher base URL, with an optional Range
/// header; the response's status, headers and body bytes.
async fn get(
    base: &str,
    path: &str,
    token: &str,
    range: Option<&str>,
) -> TestResult<(reqwest::StatusCode, reqwest::header::HeaderMap, Vec<u8>)> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut builder = client.get(format!("{base}{path}")).bearer_auth(token);
    if let Some(range) = range {
        builder = builder.header(reqwest::header::RANGE, range);
    }
    let response = builder.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.bytes().await?.to_vec();
    Ok((status, headers, body))
}

/// A header's value as a string, empty when absent.
fn header<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

/// Seeds a run owned by the given principal, directly through the store.
async fn seed_run(stack: &Stack, owner_id: Uuid) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    stack
        .store
        .create_run(
            run_id,
            owner_id,
            "claude-code",
            "claude-cli",
            "seeded for the artifact suite",
            false,
            None,
            None,
            "local",
            std::time::Duration::from_secs(30),
        )
        .await?;
    Ok(run_id)
}

/// The artifact suite's boot: the real stack, no fake harnesses (nothing
/// launches — rows are seeded).
async fn boot() -> TestResult<(Stack, Vec<Container>)> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let stack = match boot_stack(&docker, &mut started, None, false).await {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    Ok((stack, started))
}

/// A1/A2/A3/A4: metadata on every new upload, honest legacy rows, the
/// guard matrix with its audit, and the tombstone semantics.
#[tokio::test]
async fn artifact_metadata_and_the_guarded_read() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = metadata_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn metadata_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;
    let admin = stack.admin.token.clone();
    let run_id = seed_run(stack, alice.principal_id).await?;
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");

    // --- A1: every new upload carries its lifecycle metadata ------------
    // one streamed event, so the real upload_run_logs path writes both logs
    let lease = aioverload_launcher::state::RunLease {
        run_id,
        owner_replica_id: "local".into(),
        fencing_epoch: 1,
    };
    stack
        .store
        .append_event(
            &lease,
            1,
            &aioverload_launcher::state::RunEvent::new(
                "log",
                json!({ "line": "the seeded event" }),
            ),
            &aioverload_launcher::config::EventsQuotaConfig::default(),
        )
        .await?;
    let raw_lines = vec!["the raw protocol line".to_string()];
    artifacts
        .upload_run_logs(&stack.store, run_id, &raw_lines)
        .await?;
    let change_set = aioverload_events::action::ChangeSet {
        files: vec![aioverload_events::action::ChangeSetFile {
            path: "src/lib.rs".to_string(),
            content_base64: {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(b"fn main() {}")
            },
        }],
        deletions: vec!["old.rs".to_string()],
    };
    artifacts
        .upload_change_set(&stack.store, run_id, &change_set)
        .await?;

    let recorded = stack.store.artifacts(run_id).await?;
    assert_eq!(recorded.len(), 3, "the two logs and the change-set");
    let expected = [
        (OUTPUT_LOG, "run-output", "application/x-ndjson"),
        (EVENT_LOG, "run-events", "application/x-ndjson"),
        (CHANGE_SET, "change-set", "application/json"),
    ];
    for (kind, retention_class, content_type) in expected {
        let record = recorded
            .iter()
            .find(|record| record.kind == kind)
            .unwrap_or_else(|| panic!("the {kind} artifact is recorded"));
        let bytes = stack
            .object_store
            .get(&Path::from(record.uri.as_str()))
            .await?
            .bytes()
            .await?;
        let recomputed: String = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            record.sha256.as_deref(),
            Some(recomputed.as_str()),
            "the {kind} sha256 recomputes over the stored bytes"
        );
        assert_eq!(record.sha256.as_ref().map(String::len), Some(64));
        assert_eq!(
            record.retention_class.as_deref(),
            Some(retention_class),
            "the {kind} retention class"
        );
        assert_eq!(
            record.content_type.as_deref(),
            Some(content_type),
            "the {kind} content type"
        );
        assert_eq!(record.schema_version, Some(1), "the {kind} schema version");
        assert_eq!(
            record.expires_at, None,
            "no class duration is configured yet: {kind} never expires"
        );
        assert_eq!(record.size_bytes, Some(bytes.len() as i64));
    }

    // --- A2: a legacy row (the 0007 shape) stays honestly NULL ----------
    let legacy_id = Uuid::now_v7();
    let legacy_key = format!("test/runs/{run_id}/output-log-{legacy_id}.jsonl");
    let legacy_body = b"the legacy bytes\n";
    stack
        .object_store
        .put(
            &Path::from(legacy_key.as_str()),
            aioverload_shared::object_store::PutPayload::from(legacy_body.to_vec()),
        )
        .await?;
    sqlx::query(
        "INSERT INTO run_artifacts (id, run_id, kind, uri, size_bytes) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(legacy_id)
    .bind(run_id)
    .bind(OUTPUT_LOG)
    .bind(&legacy_key)
    .bind(legacy_body.len() as i64)
    .execute(stack.store.pool())
    .await?;

    // the DTO is additive: the new rows carry the fields, the legacy row
    // serializes exactly as before
    let (status, _headers, body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let dto: Value = serde_json::from_slice(&body)?;
    let listed = dto["artifacts"].as_array().expect("the artifacts");
    assert_eq!(listed.len(), 4);
    let legacy_dto = listed
        .iter()
        .find(|artifact| artifact["id"].as_str() == Some(legacy_id.to_string().as_str()))
        .expect("the legacy artifact lists");
    for absent in [
        "sha256",
        "content_type",
        "schema_version",
        "retention_class",
        "expires_at",
    ] {
        assert!(
            legacy_dto.get(absent).is_none(),
            "the legacy row serializes without `{absent}`: {legacy_dto}"
        );
    }
    let new_dto = listed
        .iter()
        .find(|artifact| artifact["kind"].as_str() == Some(CHANGE_SET))
        .expect("the change-set lists");
    assert!(new_dto["sha256"].as_str().is_some());
    assert_eq!(new_dto["retention_class"].as_str(), Some("change-set"));
    assert_eq!(new_dto["schema_version"].as_i64(), Some(1));

    // --- the guarded read: bytes and exact headers ----------------------
    let output = recorded
        .iter()
        .find(|record| record.kind == OUTPUT_LOG)
        .expect("the output log");
    let (status, headers, body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", output.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let expected_body = b"the raw protocol line\n";
    assert_eq!(body, expected_body, "the exact stored bytes");
    assert_eq!(header(&headers, "content-type"), "application/x-ndjson");
    assert_eq!(
        header(&headers, "content-length"),
        expected_body.len().to_string()
    );
    assert_eq!(
        header(&headers, "content-disposition"),
        format!("attachment; filename=\"output-log-{}.jsonl\"", output.id)
    );
    assert_eq!(header(&headers, "x-content-type-options"), "nosniff");
    assert_eq!(header(&headers, "cache-control"), "private, no-store");
    assert_eq!(header(&headers, "accept-ranges"), "bytes");

    let change_set_record = recorded
        .iter()
        .find(|record| record.kind == CHANGE_SET)
        .expect("the change-set");
    let (status, headers, body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", change_set_record.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "application/json");
    let parsed: Value = serde_json::from_slice(&body)?;
    assert_eq!(parsed["deletions"][0].as_str(), Some("old.rs"));

    // the legacy row reads as octet-stream + nosniff (A2)
    let (status, headers, body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{legacy_id}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, legacy_body);
    assert_eq!(header(&headers, "content-type"), "application/octet-stream");
    assert_eq!(header(&headers, "x-content-type-options"), "nosniff");

    // --- A3: the guard matrix -------------------------------------------
    // the org-admin reads any artifact
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", output.id),
        &admin,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the org-admin reads");
    // a foreign authenticated principal is denied, and the denial is audited
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", output.id),
        &bob.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "bob is denied");
    let mut audited = false;
    for _ in 0..50 {
        let response = stack
            .client()
            .get(format!("{}/v0/audit", stack.iam_base))
            .bearer_auth(&admin)
            .send()
            .await?;
        let audit: Value = response.json().await?;
        let found = audit["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .any(|event| {
                event["action"].as_str() == Some("launcher.agents.read")
                    && event["kind"].as_str() == Some("deny")
                    && event["principal_id"].as_str() == Some(bob.principal_id.to_string().as_str())
                    && event["resource"].as_str() == Some(format!("LauncherRun::{run_id}").as_str())
            });
        if found {
            audited = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(audited, "the denial is audited on iam's trail");
    // an artifact of another run is a uniform 404 — no cross-run oracle
    let other_run = seed_run(stack, alice.principal_id).await?;
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{other_run}/artifacts/{}", output.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    // an unknown artifact id is the same 404
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", Uuid::now_v7()),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    // a malformed artifact id is the same 404
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/not-a-uuid"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    // an unknown run denies at the guard — the resolver's unknown posture,
    // exactly like read_run
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{}/artifacts/{}", Uuid::now_v7(), output.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // --- header injection is impossible ---------------------------------
    // a poisoned row (kind, uri and content type carrying CRLF and quotes)
    // degrades to sanitized headers, never to injected ones
    let poisoned_id = Uuid::now_v7();
    let poisoned_key = format!("test/runs/{run_id}/ev\"il\r\nX-Evil: 1.json");
    stack
        .object_store
        .put(
            &Path::from(poisoned_key.as_str()),
            aioverload_shared::object_store::PutPayload::from(b"poisoned".to_vec()),
        )
        .await?;
    sqlx::query(
        "INSERT INTO run_artifacts (id, run_id, kind, uri, size_bytes, content_type) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(poisoned_id)
    .bind(run_id)
    .bind("ev\"il\r\nX-Evil: injected")
    .bind(&poisoned_key)
    .bind(8_i64)
    .bind("text/plain\r\nX-Evil: 1")
    .execute(stack.store.pool())
    .await?;
    let (status, headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{poisoned_id}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        headers.get("x-evil").is_none(),
        "no injected header survives: {headers:?}"
    );
    assert_eq!(
        header(&headers, "content-type"),
        "application/octet-stream",
        "a CRLF-carrying content type falls back to the safe default"
    );
    let disposition = header(&headers, "content-disposition");
    assert!(
        !disposition.contains('\r') && !disposition.contains('\n'),
        "no CR/LF survives into the header: {disposition}"
    );
    assert_eq!(
        disposition, "attachment; filename=\"ev_il__X-Evil__1.json\"",
        "the poisoned quote and CRLF are sanitized out of the filename"
    );

    // --- A4: the tombstone semantics ------------------------------------
    sqlx::query("UPDATE run_artifacts SET deleted_at = now() WHERE id = $1")
        .bind(output.id)
        .execute(stack.store.pool())
        .await?;
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", output.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::GONE, "a tombstone is a 410");
    // the listing never shows tombstoned rows
    let (status, _headers, body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let dto: Value = serde_json::from_slice(&body)?;
    let listed = dto["artifacts"].as_array().expect("the artifacts");
    assert!(
        listed
            .iter()
            .all(|artifact| artifact["id"].as_str() != Some(output.id.to_string().as_str())),
        "the tombstoned artifact is out of the DTO: {listed:?}"
    );
    assert_eq!(listed.len(), 4, "the other four still list");
    // after the hard delete the same read is a 404
    sqlx::query("DELETE FROM run_artifacts WHERE id = $1")
        .bind(output.id)
        .execute(stack.store.pool())
        .await?;
    let (status, _headers, _body) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", output.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    Ok(())
}

/// The race-injection hook: runs once inside `get_opts`, before the
/// inner get — the row changes between the handler's row read and the
/// object get, deterministically.
type GetHook = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

/// A test object store wrapping the stack's in-memory store: it records
/// every `get_opts` range, can run one hook inside `get_opts` (the
/// retention-race injection — the row changes between the handler's row
/// read and the object get) and can gate a range stream's second chunk
/// (the streaming proof — a materializing handler deadlocks on the gate,
/// a streaming one answers the first bytes while it is closed).
struct HookedStore {
    /// The real bytes.
    inner: Arc<aioverload_shared::object_store::memory::InMemory>,
    /// Runs once inside the next `get_opts`, before the inner get.
    on_get: std::sync::Mutex<Option<GetHook>>,
    /// When armed, a range response's second chunk waits on this notify.
    gate: std::sync::Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Every range `get_opts` was called with, in order.
    seen_ranges: std::sync::Mutex<Vec<Option<aioverload_shared::object_store::GetRange>>>,
}

impl std::fmt::Debug for HookedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookedStore").finish_non_exhaustive()
    }
}

impl std::fmt::Display for HookedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HookedStore")
    }
}

#[async_trait::async_trait]
impl aioverload_shared::object_store::ObjectStore for HookedStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: aioverload_shared::object_store::PutPayload,
        options: aioverload_shared::object_store::PutOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::PutResult> {
        self.inner.put_opts(location, payload, options).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::PutMultipartOptions,
    ) -> aioverload_shared::object_store::Result<
        Box<dyn aioverload_shared::object_store::MultipartUpload>,
    > {
        self.inner.put_multipart_opts(location, options).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::GetOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::GetResult> {
        use futures::StreamExt;
        self.seen_ranges.lock().unwrap().push(options.range.clone());
        let had_range = options.range.is_some();
        let hook = self.on_get.lock().unwrap().take();
        if let Some(hook) = hook {
            hook().await;
        }
        let result = self.inner.get_opts(location, options).await?;
        let gate = self.gate.lock().unwrap().clone();
        let Some(gate) = gate.filter(|_| had_range) else {
            return Ok(result);
        };
        // the gated stream: the range's bytes in two chunks with the gate
        // between — the double materializes its own side (its business),
        // the proof is that the HANDLER streams what it is given
        let meta = result.meta.clone();
        let range = result.range.clone();
        let bytes = result.bytes().await?;
        let mid = bytes.len() / 2;
        let first = bytes.slice(..mid);
        let second = bytes.slice(mid..);
        let stream = futures::stream::once(async move { Ok(first) })
            .chain(futures::stream::once(async move {
                gate.notified().await;
                Ok(second)
            }))
            .boxed();
        Ok(aioverload_shared::object_store::GetResult {
            payload: aioverload_shared::object_store::GetResultPayload::Stream(stream),
            meta,
            range,
            attributes: Default::default(),
            extensions: Default::default(),
        })
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            aioverload_shared::object_store::Result<Path>,
        >,
    ) -> futures::stream::BoxStream<'static, aioverload_shared::object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        self.inner.list(prefix)
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Path>,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::CopyOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::RenameOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

/// A5 + A4's race half: the range matrix, the streaming proof and the
/// object-miss re-read.
#[tokio::test]
async fn ranges_streaming_and_the_retention_race() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = range_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn range_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let run_id = seed_run(stack, alice.principal_id).await?;
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");

    // a 1000-byte object with a deterministic pattern
    let body: Vec<u8> = (0..1000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let key = artifacts
        .upload(&stack.store, run_id, OUTPUT_LOG, &body)
        .await?;
    let recorded = stack.store.artifacts(run_id).await?;
    let record = recorded
        .iter()
        .find(|record| record.uri == key)
        .expect("the uploaded artifact")
        .clone();
    let url = format!("/v0/agents/{run_id}/artifacts/{}", record.id);

    // --- the range matrix (A5) ------------------------------------------
    // open range from 0: the whole object, as a 206
    let (status, headers, bytes) =
        get(&stack.launcher_base, &url, &alice.token, Some("bytes=0-")).await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 0-999/1000");
    assert_eq!(header(&headers, "content-length"), "1000");
    assert_eq!(bytes, body);
    // a bounded range
    let (status, headers, bytes) =
        get(&stack.launcher_base, &url, &alice.token, Some("bytes=2-5")).await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 2-5/1000");
    assert_eq!(header(&headers, "content-length"), "4");
    assert_eq!(bytes, &body[2..6]);
    // an end past EOF clamps per RFC 7233
    let (status, headers, bytes) = get(
        &stack.launcher_base,
        &url,
        &alice.token,
        Some("bytes=990-5000"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 990-999/1000");
    assert_eq!(header(&headers, "content-length"), "10");
    assert_eq!(bytes, &body[990..]);
    // a start at the size is unsatisfiable — and the 416 carries the same
    // protective headers as the 200/206 paths
    let (status, headers, _bytes) = get(
        &stack.launcher_base,
        &url,
        &alice.token,
        Some("bytes=1000-"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(header(&headers, "content-range"), "bytes */1000");
    assert_eq!(header(&headers, "x-content-type-options"), "nosniff");
    assert_eq!(header(&headers, "cache-control"), "private, no-store");
    let (status, _headers, _bytes) = get(
        &stack.launcher_base,
        &url,
        &alice.token,
        Some("bytes=1000-1001"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::RANGE_NOT_SATISFIABLE);
    // a suffix range
    let (status, headers, bytes) =
        get(&stack.launcher_base, &url, &alice.token, Some("bytes=-4")).await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 996-999/1000");
    assert_eq!(bytes, &body[996..]);
    // a suffix longer than the object is the whole object
    let (status, headers, bytes) = get(
        &stack.launcher_base,
        &url,
        &alice.token,
        Some("bytes=-5000"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 0-999/1000");
    assert_eq!(bytes, body);
    // a multi-range header is ignored: the full 200
    let (status, headers, bytes) = get(
        &stack.launcher_base,
        &url,
        &alice.token,
        Some("bytes=0-1,3-4"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(header(&headers, "content-length"), "1000");
    assert_eq!(bytes, body);
    // a malformed header is ignored the same way
    let (status, _headers, bytes) =
        get(&stack.launcher_base, &url, &alice.token, Some("bytes=abc")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(bytes, body);
    let (status, _headers, bytes) =
        get(&stack.launcher_base, &url, &alice.token, Some("bytes=5-2")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(bytes, body);

    // a legacy row with a NULL size: the range resolves through one head()
    let legacy_id = Uuid::now_v7();
    let legacy_key = format!("test/runs/{run_id}/output-log-{legacy_id}.jsonl");
    stack
        .object_store
        .put(
            &Path::from(legacy_key.as_str()),
            aioverload_shared::object_store::PutPayload::from(body.clone()),
        )
        .await?;
    sqlx::query("INSERT INTO run_artifacts (id, run_id, kind, uri) VALUES ($1, $2, $3, $4)")
        .bind(legacy_id)
        .bind(run_id)
        .bind(OUTPUT_LOG)
        .bind(&legacy_key)
        .execute(stack.store.pool())
        .await?;
    let (status, headers, bytes) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{legacy_id}"),
        &alice.token,
        Some("bytes=2-5"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&headers, "content-range"), "bytes 2-5/1000");
    assert_eq!(header(&headers, "content-type"), "application/octet-stream");
    assert_eq!(bytes, &body[2..6]);

    // the empty object: a 200 with no bytes, and any range unsatisfiable
    let empty_key = artifacts
        .upload(&stack.store, run_id, EVENT_LOG, b"")
        .await?;
    let empty_record = stack
        .store
        .artifacts(run_id)
        .await?
        .into_iter()
        .find(|record| record.uri == empty_key)
        .expect("the empty artifact");
    let (status, headers, bytes) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", empty_record.id),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(header(&headers, "content-length"), "0");
    assert!(bytes.is_empty());
    let (status, headers, _bytes) = get(
        &stack.launcher_base,
        &format!("/v0/agents/{run_id}/artifacts/{}", empty_record.id),
        &alice.token,
        Some("bytes=0-"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(header(&headers, "content-range"), "bytes */0");
    assert_eq!(header(&headers, "x-content-type-options"), "nosniff");
    assert_eq!(header(&headers, "cache-control"), "private, no-store");

    // --- the hooked launcher: streaming proof and the retention race ----
    let hooked = Arc::new(HookedStore {
        inner: stack.object_store.clone(),
        on_get: std::sync::Mutex::new(None),
        gate: std::sync::Mutex::new(None),
        seen_ranges: std::sync::Mutex::new(Vec::new()),
    });
    let hooked_store: Arc<dyn aioverload_shared::object_store::ObjectStore> = hooked.clone();
    let launcher =
        build_launcher_with_artifacts(stack, None, Some(Artifacts::new(hooked_store, "test")))?;
    let commands: Arc<dyn aioverload_launcher::launch::RunCommandPort> = Arc::new(launcher.clone());
    let app_state = Arc::new(aioverload_launcher::http::AppState::new(launcher, commands));
    let guard = launcher_guard(
        &stack.iam_base,
        &stack.signing_public,
        &stack.store,
        &stack.bus,
    )?;
    let served = serve_router(aioverload_launcher::http::router(app_state, guard, false)).await?;

    // the streaming proof: the 206's first bytes arrive while the second
    // chunk is gated — a handler riding get_range/bytes() would deadlock
    // here instead of answering
    let gate = Arc::new(tokio::sync::Notify::new());
    *hooked.gate.lock().unwrap() = Some(gate.clone());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut response = client
        .get(format!("{}{}", served.base, url))
        .bearer_auth(&alice.token)
        .header(reqwest::header::RANGE, "bytes=100-899")
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response
            .headers()
            .get("content-range")
            .and_then(|value| value.to_str().ok()),
        Some("bytes 100-899/1000")
    );
    let mut received = Vec::new();
    while received.len() < 400 {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), response.chunk())
            .await??
            .expect("the stream is not done");
        received.extend_from_slice(&chunk[..]);
    }
    assert_eq!(
        received.len(),
        400,
        "the first half streamed while the gate was closed"
    );
    let parked =
        tokio::time::timeout(std::time::Duration::from_millis(500), response.chunk()).await;
    assert!(
        parked.is_err(),
        "the second half waits on the gate — the body is a stream, not a materialized buffer"
    );
    gate.notify_one();
    while received.len() < 800 {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), response.chunk())
            .await??
            .expect("the stream is not done");
        received.extend_from_slice(&chunk[..]);
    }
    assert_eq!(received, &body[100..900], "the exact range bytes");
    // and the range rode get_opts, never a full-body fetch
    let seen = hooked.seen_ranges.lock().unwrap().clone();
    assert_eq!(
        seen.last().cloned().flatten(),
        Some(aioverload_shared::object_store::GetRange::Bounded(100..900)),
        "the 206 rode get_opts with the resolved range: {seen:?}"
    );
    *hooked.gate.lock().unwrap() = None;

    // --- the retention race: the object miss re-reads the row once ------
    // (a) tombstoned between the row read and the object get → 410
    let race_tombstone = Uuid::now_v7();
    sqlx::query("INSERT INTO run_artifacts (id, run_id, kind, uri) VALUES ($1, $2, $3, $4)")
        .bind(race_tombstone)
        .bind(run_id)
        .bind(OUTPUT_LOG)
        .bind(format!(
            "test/runs/{run_id}/never-uploaded-{race_tombstone}.jsonl"
        ))
        .execute(stack.store.pool())
        .await?;
    let pool = stack.store.pool().clone();
    *hooked.on_get.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            sqlx::query("UPDATE run_artifacts SET deleted_at = now() WHERE id = $1")
                .bind(race_tombstone)
                .execute(&pool)
                .await
                .expect("the race tombstone lands");
        })
    }));
    let (status, _headers, _body) = get(
        &served.base,
        &format!("/v0/agents/{run_id}/artifacts/{race_tombstone}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned meanwhile is a 410"
    );

    // (b) hard-deleted in the same window → 404
    let race_deleted = Uuid::now_v7();
    sqlx::query("INSERT INTO run_artifacts (id, run_id, kind, uri) VALUES ($1, $2, $3, $4)")
        .bind(race_deleted)
        .bind(run_id)
        .bind(OUTPUT_LOG)
        .bind(format!(
            "test/runs/{run_id}/never-uploaded-{race_deleted}.jsonl"
        ))
        .execute(stack.store.pool())
        .await?;
    let pool = stack.store.pool().clone();
    *hooked.on_get.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            sqlx::query("DELETE FROM run_artifacts WHERE id = $1")
                .bind(race_deleted)
                .execute(&pool)
                .await
                .expect("the race delete lands");
        })
    }));
    let (status, _headers, _body) = get(
        &served.base,
        &format!("/v0/agents/{run_id}/artifacts/{race_deleted}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "hard-deleted meanwhile is a 404"
    );

    // (c) the row still live with its bytes missing → a 500 naming the
    // corruption, never a guess
    let corrupt = Uuid::now_v7();
    sqlx::query("INSERT INTO run_artifacts (id, run_id, kind, uri) VALUES ($1, $2, $3, $4)")
        .bind(corrupt)
        .bind(run_id)
        .bind(OUTPUT_LOG)
        .bind(format!("test/runs/{run_id}/never-uploaded-{corrupt}.jsonl"))
        .execute(stack.store.pool())
        .await?;
    let (status, _headers, body) = get(
        &served.base,
        &format!("/v0/agents/{run_id}/artifacts/{corrupt}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let body: Value = serde_json::from_slice(&body)?;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("missing"),
        "the 500 names the missing bytes: {body}"
    );
    served.task.abort();
    Ok(())
}
