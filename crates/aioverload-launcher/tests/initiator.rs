//! The run initiator (the members arm): the human a run is initiated for
//! reads the run record, its artifact bytes and its output beside the
//! owner — and nothing more. The resolver exposes the stored initiator as
//! the resource's `members` (an empty set for a pre-column NULL row, so
//! legacy runs deny exactly as before); the read actions
//! (`launcher.agents.read`, `launcher.agents.output`) carry the arm while
//! `stop` stays owner-only; the NATS create accepts a non-null initiator
//! only from a machine publisher or as the publisher's own id, and a
//! replay naming a different initiator conflicts (the initiator rides the
//! create hash).
//!
//! The stack is the real one (Postgres, NATS, iam in process, the guarded
//! launcher daemon, the stub sandbox/harness for the NATS-face launches);
//! the matrix rows are seeded directly through the store, the NATS-face
//! runs go through the real journaled pipeline.

mod common;

use std::time::Duration;

use aioverload_events::EventEnvelope;
use aioverload_events::command::payload_hash;
use aioverload_events::subject::Version;
use aioverload_launcher::artifacts::{Artifacts, OUTPUT_LOG};
use aioverload_launcher::commands as face;
use aioverload_launcher::state::{RunEvent, RunStatus};
use common::{
    ALICE_NAME, ALICE_PASSWORD, BOB_NAME, BOB_PASSWORD, Container, Stack, TestResult, boot_stack,
    remove_container,
};
use serde_json::{Value, json};
use uuid::Uuid;

/// A raw HTTP GET against the launcher, with an optional Range header.
async fn get(
    stack: &Stack,
    path: &str,
    token: &str,
    range: Option<&str>,
) -> TestResult<(reqwest::StatusCode, reqwest::header::HeaderMap, Vec<u8>)> {
    let mut builder = stack
        .client()
        .get(format!("{}{path}", stack.launcher_base))
        .bearer_auth(token);
    if let Some(range) = range {
        builder = builder.header(reqwest::header::RANGE, range);
    }
    let response = builder.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.bytes().await?.to_vec();
    Ok((status, headers, body))
}

/// A raw HTTP POST against the launcher.
async fn post(stack: &Stack, path: &str, token: &str) -> TestResult<(reqwest::StatusCode, Value)> {
    let response = stack
        .client()
        .post(format!("{}{path}", stack.launcher_base))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await?;
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// Seeds a run with the given owner and initiator, one streamed event and
/// the two run-log artifacts — everything the read matrix needs.
async fn seed_run(stack: &Stack, owner_id: Uuid, initiator_id: Option<Uuid>) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    let lease = stack
        .store
        .create_run(
            run_id,
            owner_id,
            "ours",
            "ours",
            "seeded for the initiator suite",
            false,
            None,
            initiator_id,
            "local",
            Duration::from_secs(30),
        )
        .await?;
    stack
        .store
        .append_event(
            &lease,
            1,
            &RunEvent::new("log", json!({ "line": "the seeded event" })),
            &aioverload_launcher::config::EventsQuotaConfig::default(),
        )
        .await?;
    // A completed run: `/output` on a non-terminal run follows durable
    // events until terminal (proven in `ha_leases.rs`), whereas this read
    // matrix asserts the replayed body of a closed run.
    stack
        .store
        .finish(&lease, RunStatus::Succeeded, Some(0), None)
        .await?;
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    artifacts
        .upload_run_logs(&stack.store, run_id, &["the raw protocol line".to_string()])
        .await?;
    Ok(run_id)
}

/// The resolver and the HTTP read matrix on one boot: the initiator reads,
/// everyone else denies, stop stays owner-only, the legacy NULL row denies
/// exactly as before.
#[tokio::test]
async fn the_initiator_reads_beside_the_owner_and_nobody_else_does() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None, false).await;
    let stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let scenario = matrix_scenario(&stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    common::assert_containers_gone(&docker, &names).await;
    Ok(())
}

async fn matrix_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;
    let admin = stack.admin.token.clone();
    let run_id = seed_run(stack, stack.admin.principal_id, Some(alice.principal_id)).await?;
    let legacy_id = seed_run(stack, stack.admin.principal_id, None).await?;

    // --- the resolver: the initiator is the members arm -----------------
    let attributes = stack
        .store
        .resolve_attributes("LauncherRun", &run_id.to_string())
        .await?
        .expect("the run resolves");
    assert_eq!(attributes.owner, vec![stack.admin.principal_id]);
    assert_eq!(
        attributes.members,
        vec![alice.principal_id],
        "the initiator is the members arm"
    );
    let legacy = stack
        .store
        .resolve_attributes("LauncherRun", &legacy_id.to_string())
        .await?
        .expect("the legacy run resolves");
    assert_eq!(
        legacy.members,
        Vec::<Uuid>::new(),
        "a NULL initiator resolves an EMPTY member set — never an omitted attribute"
    );
    assert!(
        stack
            .store
            .resolve_attributes("LauncherRun", "not-a-uuid")
            .await?
            .is_none(),
        "an unparsable id answers unknown"
    );
    assert!(
        stack
            .store
            .resolve_attributes("WorkItem", &run_id.to_string())
            .await?
            .is_none(),
        "every other kind answers unknown"
    );

    // --- the initiator reads: record, artifact bytes (206), output ------
    let (status, _, body) = get(stack, &format!("/v0/agents/{run_id}"), &alice.token, None).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the initiator reads the run"
    );
    let record: Value = serde_json::from_slice(&body)?;
    assert_eq!(record["id"], run_id.to_string());
    assert!(
        record.get("initiator_id").is_none(),
        "the public RunRecord never carries the initiator: {record}"
    );

    let artifact_id = stack
        .store
        .artifacts(run_id)
        .await?
        .into_iter()
        .find(|record| record.kind == OUTPUT_LOG)
        .expect("the output log artifact")
        .id;
    let (status, headers, body) = get(
        stack,
        &format!("/v0/agents/{run_id}/artifacts/{artifact_id}"),
        &alice.token,
        Some("bytes=0-3"),
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::PARTIAL_CONTENT,
        "the initiator reads a byte range of the artifact"
    );
    assert_eq!(body.len(), 4, "the range is honored: {body:?}");
    assert!(
        headers
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("bytes 0-3/")),
        "the content-range header rides: {headers:?}"
    );

    let (status, headers, body) = get(
        stack,
        &format!("/v0/agents/{run_id}/output"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the initiator reads the output"
    );
    assert_eq!(
        headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream"),
        "the output is the SSE stream"
    );
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("\"seq\":1") && text.contains("the seeded event"),
        "the first frame replays the seeded event: {text}"
    );

    // --- everyone else denies --------------------------------------------
    for (path, range) in [
        (format!("/v0/agents/{run_id}"), None),
        (
            format!("/v0/agents/{run_id}/artifacts/{artifact_id}"),
            Some("bytes=0-3"),
        ),
        (format!("/v0/agents/{run_id}/output"), None),
    ] {
        let (status, _, body) = get(stack, &path, &bob.token, range).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "another human is denied on {path}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // the initiator does NOT acquire stop — the members arm widens reads only
    let (status, body) = post(stack, &format!("/v0/agents/{run_id}/stop"), &alice.token).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the initiator cannot stop the run: {body}"
    );

    // the org-admin role arm is unchanged
    let (status, _, _) = get(stack, &format!("/v0/agents/{run_id}"), &admin, None).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the org-admin reads");

    // the legacy NULL row denies the non-owner exactly as before
    let (status, _, _) = get(
        stack,
        &format!("/v0/agents/{legacy_id}"),
        &alice.token,
        None,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a legacy NULL-initiator run denies the non-owner"
    );
    let (status, _, _) = get(stack, &format!("/v0/agents/{legacy_id}"), &admin, None).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin reads the legacy run"
    );
    Ok(())
}

/// Mints a machine-principal token through iam's real API.
async fn mint_machine_token(stack: &Stack, name: &str) -> TestResult<(String, Uuid)> {
    let http = reqwest::Client::new();
    let response = http
        .post(format!("{}/v0/principals", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .json(&json!({ "kind": "machine", "name": name, "scopes": ["events.sandbox"] }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the machine creation failed: {}", response.text().await?).into());
    }
    let id: Uuid = response.json::<Value>().await?["id"]
        .as_str()
        .expect("an id")
        .parse()?;
    let response = http
        .post(format!("{}/v0/api-keys", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .json(&json!({ "principal_id": id, "name": "initiator-key" }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the api key creation failed: {}", response.text().await?).into());
    }
    let api_key = response.json::<Value>().await?["plaintext"]
        .as_str()
        .expect("a key")
        .to_string();
    let response = http
        .post(format!("{}/v0/tokens/exchange", stack.iam_base))
        .json(&json!({ "api_key": api_key }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the exchange failed: {}", response.text().await?).into());
    }
    Ok((
        response.json::<Value>().await?["token"]
            .as_str()
            .expect("a token")
            .to_string(),
        id,
    ))
}

/// Publishes one create command on the NATS face and awaits its correlated
/// reply on the run's reply channel — the production JetStream path with a
/// fresh proof per envelope. The reply channel is the one answer every
/// outcome travels on: a handler-level refusal (the anti-spoof) records no
/// journal row, so polling the store would never see it.
async fn create_over_nats(
    stack: &Stack,
    token: &str,
    run_id: Uuid,
    initiator_id: Option<Uuid>,
) -> TestResult<Value> {
    let subject = aioverload_events::command::command_subject(
        face::DOMAIN,
        Version::V0,
        face::KIND,
        run_id.to_string(),
        "create",
    )?;
    let mut payload = json!({ "harness": "ours", "prompt": "the initiator probe" });
    if let Some(initiator_id) = initiator_id {
        payload["initiator_id"] = json!(initiator_id);
    }
    let envelope = EventEnvelope::new("initiator-test", payload);
    let command_id = envelope.id;
    let bytes = serde_json::to_vec(&envelope)?;
    let response = stack
        .client()
        .post(format!("{}/v0/command-proofs", stack.iam_base))
        .bearer_auth(token)
        .json(&json!({ "subject": subject.to_string(), "payload_hash": payload_hash(&bytes) }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the proof mint failed: {}", response.text().await?).into());
    }
    let proof = response.json::<Value>().await?["proof"]
        .as_str()
        .expect("a proof")
        .to_string();
    let mut replies = stack
        .bus
        .client()
        .subscribe(format!("launcher.v0.run.{run_id}.evt.reply"))
        .await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, bytes)
        .await?;
    let reply = tokio::time::timeout(Duration::from_secs(30), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| format!("the create reply for {run_id} timed out"))?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply: EventEnvelope<Value> = serde_json::from_slice(&reply.payload)?;
    if reply.payload["command_id"].as_str() != Some(command_id.to_string().as_str()) {
        return Err(format!(
            "the reply correlates to {} but the command was {command_id}",
            reply.payload["command_id"]
        )
        .into());
    }
    Ok(reply.payload["outcome"].clone())
}

/// The NATS-face anti-spoof: a machine names any initiator, a human only
/// their own, and a replay naming a different initiator conflicts.
#[tokio::test]
async fn the_nats_create_accepts_machine_or_self_and_conflicts_on_replay() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None, true).await;
    let stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let scenario = nats_scenario(&stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    common::assert_containers_gone(&docker, &names).await;
    Ok(())
}

async fn nats_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;
    let (machine_token, machine_id) = mint_machine_token(stack, "initiator-factory").await?;
    // the runs stay alive for the assertions (the stub's canned turn would
    // otherwise complete first)
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);

    // a human naming ANOTHER initiator is refused before any effect
    let spoofed = Uuid::now_v7();
    let outcome = create_over_nats(stack, &alice.token, spoofed, Some(bob.principal_id)).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .is_some_and(|error| error.contains("initiator_id")),
        "the spoofed initiator is refused: {outcome}"
    );
    assert!(
        stack.store.run(spoofed).await?.is_none(),
        "the refused create persisted nothing"
    );

    // a machine names any initiator: the run belongs to the machine, the
    // initiator is the human — who then reads it over HTTP (the members arm
    // end to end)
    let run_id = Uuid::now_v7();
    let outcome = create_over_nats(stack, &machine_token, run_id, Some(alice.principal_id)).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the machine's create is accepted: {outcome}"
    );
    let (owner, initiator): (Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT owner_id, initiator_id FROM runs WHERE id = $1")
            .bind(run_id)
            .fetch_one(stack.store.pool())
            .await?;
    assert_eq!(owner, machine_id, "the machine owns the run");
    assert_eq!(
        initiator,
        Some(alice.principal_id),
        "the human is the initiator"
    );
    let (status, _, _) = get(stack, &format!("/v0/agents/{run_id}"), &alice.token, None).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the initiator reads the machine-owned run over HTTP"
    );

    // a human naming their OWN id is accepted (the self arm)
    let own = Uuid::now_v7();
    let outcome = create_over_nats(stack, &alice.token, own, Some(alice.principal_id)).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the publisher's own id is accepted: {outcome}"
    );

    // a replay of the same run id naming a DIFFERENT initiator conflicts —
    // the initiator rides the create hash, never a silent keep-first
    let outcome = create_over_nats(stack, &machine_token, run_id, Some(bob.principal_id)).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .is_some_and(|error| error.contains("different owner, initiator")),
        "the divergent replay conflicts: {outcome}"
    );
    let initiator: (Option<Uuid>,) = sqlx::query_as("SELECT initiator_id FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(stack.store.pool())
        .await?;
    assert_eq!(
        initiator.0,
        Some(alice.principal_id),
        "the conflict changed nothing"
    );

    // a replay with the SAME content replays the run (idempotence preserved)
    let outcome = create_over_nats(stack, &machine_token, run_id, Some(alice.principal_id)).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the same-content replay answers the run: {outcome}"
    );
    assert_eq!(
        outcome["Ok"]["id"].as_str().map(str::to_string),
        Some(run_id.to_string()),
        "the replay answers the same run"
    );
    Ok(())
}
