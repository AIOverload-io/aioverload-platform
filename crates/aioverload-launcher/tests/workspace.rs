//! The workspace hand-off proofs (ADR-0026 §3): the snapshot seed in, the
//! change-set out, over the real stack — real Postgres and NATS containers,
//! the real iam, the two HTTP-boundary stubs with real local execution, and
//! the in-memory object store as the hand-off buffer.
//!
//! What is proven, deterministically:
//!
//! - **the happy path**: the seed downloads, verifies, extracts into the
//!   workspace root and the pristine `.aioverload/base`, and removes the
//!   archive; the collect copies the manifest and the changed files out and
//!   uploads the one change-set artifact BEFORE the success commits — the
//!   first read that shows `succeeded` already carries the artifact.
//! - **the seed failures**: a SHA-256 mismatch and a key outside the
//!   connector's prefix fail the run at setup, before the agent starts; a
//!   launcher without an object store fails with the named error.
//! - **the collect failures**: a missing manifest, a dangerous path — the
//!   run finishes `failed` with the diagnostic, never `succeeded` without
//!   its artifact.
//! - **the empty change-set** is honest: a run that changed nothing
//!   succeeds with an empty artifact.
//! - **the stop race**: a stop that claims the run first wins — the run
//!   ends `stopped`, never `succeeded`, one destroy.
//! - **the NATS face**: the same workspace hand-off rides the durable
//!   command face.

mod common;

use std::time::Duration;

use base64::Engine;
use common::*;
use serde_json::{Value, json};
use sha2::Digest;
use uuid::Uuid;

use aioverload_events::command::ProofMinter;
use aioverload_events::{EventEnvelope, SharedResult};
use aioverload_launcher::launch::{LaunchRequest, WorkspaceSpec};
use aioverload_shared::object_store::{ObjectStoreExt, path::Path};

/// One request through the guarded launcher API.
async fn request(
    stack: &Stack,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut builder = stack.client().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}{}", stack.launcher_base, path),
    );
    if let Some(token) = token {
        builder = builder.bearer_auth(token);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder
        .send()
        .await
        .expect("the request reaches the daemon");
    let status = response.status();
    let text = response.text().await.expect("the body reads");
    let body: Value = serde_json::from_str(&text).unwrap_or(json!({ "raw": text }));
    (status, body)
}

/// Polls until a run reaches the expected status, returning the body read
/// at that moment — the read the ordering invariant is asserted on.
async fn await_status(stack: &Stack, token: &str, run_id: Uuid, want: &str) -> TestResult<Value> {
    for _ in 0..300 {
        let (status, body) = request(
            stack,
            "GET",
            &format!("/v0/agents/{run_id}"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "the run reads: {body}");
        if body["status"].as_str() == Some(want) {
            return Ok(body);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the run never reached `{want}`");
}

/// Launches an ours run with a workspace through the real API.
async fn launch_with_workspace(
    stack: &Stack,
    token: &str,
    workspace: Value,
) -> TestResult<(Uuid, Uuid, Uuid)> {
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(token)
        .json(&json!({
            "harness": "ours",
            "prompt": "implement the story",
            "workspace": workspace,
        }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the launch: {body}");
    Ok((
        body["id"].as_str().expect("the run id").parse()?,
        body["env_id"].as_str().expect("the env id").parse()?,
        body["session_id"]
            .as_str()
            .expect("the session id")
            .parse()?,
    ))
}

/// Launches an ours run whose seed fails synchronously (the seed phase runs
/// before the spawn, so the launch request itself fails): asserts the
/// refusal, then reads the recorded failed run — the caller-generated run
/// id makes it addressable.
async fn launch_with_failing_seed(
    stack: &Stack,
    token: &str,
    workspace: Value,
) -> TestResult<(Uuid, Value)> {
    let run_id = Uuid::now_v7();
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(token)
        .json(&json!({
            "harness": "ours",
            "prompt": "implement the story",
            "run_id": run_id,
            "workspace": workspace,
        }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the seed failure fails the launch: {body}"
    );
    let body = await_status(stack, token, run_id, "failed").await?;
    Ok((run_id, body))
}

/// Builds a snapshot archive (a tar.gz of a tiny source tree) and stores it
/// at the connector's prefix in the stack's object store; returns the key
/// and the lowercase hex SHA-256.
async fn store_snapshot(stack: &Stack, tag: &str) -> TestResult<(String, String)> {
    let staging = std::env::temp_dir().join(format!("workspace-test-{tag}-{}", Uuid::now_v7()));
    std::fs::create_dir_all(staging.join("src"))?;
    std::fs::write(staging.join("src/main.rs"), "fn main() {}\n")?;
    std::fs::write(staging.join("README.md"), "# the seeded repo\n")?;
    let archive = staging.join("snapshot.tar.gz");
    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&staging)
        .arg("src")
        .arg("README.md")
        .status()?;
    if !status.success() {
        return Err(format!("the test snapshot archive failed: {status}").into());
    }
    let bytes = std::fs::read(&archive)?;
    let digest = {
        let digest = sha2::Sha256::digest(&bytes);
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    };
    let key = format!("connectors/github/snapshots/{digest}.tar.gz");
    stack
        .object_store
        .put(
            &Path::from(key.as_str()),
            aioverload_shared::object_store::PutPayload::from(bytes),
        )
        .await?;
    let _ = std::fs::remove_dir_all(&staging);
    Ok((key, digest))
}

/// The workspace directory of one environment at the stub sandbox.
fn workspace_of(stack: &Stack, env_id: Uuid) -> std::path::PathBuf {
    stack
        .workspaces
        .lock()
        .unwrap()
        .get(&env_id)
        .cloned()
        .expect("the environment's workspace")
}

/// The change-set artifact of one run, downloaded and parsed.
async fn change_set_of(
    stack: &Stack,
    run_body: &Value,
) -> TestResult<aioverload_events::action::ChangeSet> {
    let artifacts = run_body["artifacts"].as_array().expect("the artifacts");
    let artifact = artifacts
        .iter()
        .find(|artifact| artifact["kind"].as_str() == Some("change-set"))
        .expect("the change-set artifact is recorded");
    let key = artifact["uri"].as_str().expect("the artifact key");
    let bytes = stack
        .object_store
        .get(&Path::from(key))
        .await?
        .bytes()
        .await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
struct IamMinter {
    /// The iam API base URL.
    iam_base: String,
    /// The publisher's bearer token.
    token: String,
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a aioverload_events::subject::Subject,
        payload_hash: &'a str,
    ) -> aioverload_events::command::BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = reqwest::Client::new()
                .post(format!("{}/v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("minting the proof failed: {e}"))?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// The whole workspace matrix over one booted stack.
#[tokio::test]
async fn the_workspace_handoff_holds() -> TestResult<()> {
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
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;

    // --- 1. the happy path: seed in, change-set out, the ordering -------
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (seed_key, seed_sha256) = store_snapshot(&stack, "happy").await?;
    let (run_id, env_id, session_id) = launch_with_workspace(
        &stack,
        &alice.token,
        json!({
            "seed_key": seed_key,
            "seed_sha256": seed_sha256,
            "change_set_path": ".aioverload/changes.json",
        }),
    )
    .await?;
    // the seed ran during setup, before the spawn: the workspace root
    // carries the source, the pristine base carries the reference copy,
    // and the archive is gone
    let workspace = workspace_of(&stack, env_id);
    assert_eq!(
        std::fs::read_to_string(workspace.join("src/main.rs"))?,
        "fn main() {}\n",
        "the seed extracted into the workspace root"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join(".aioverload/base/src/main.rs"))?,
        "fn main() {}\n",
        "the pristine base copy is present"
    );
    assert!(
        !workspace.join(".aioverload/seed.tar.gz").exists(),
        "the seed archive is removed after the extraction"
    );
    // the agent's edits: modify one file, add one, delete one
    await_parked_turn(&stack, session_id).await;
    std::fs::write(
        workspace.join("src/main.rs"),
        "fn main() { println!(\"hi\"); }\n",
    )?;
    std::fs::write(workspace.join("src/new.rs"), "fn new() {}\n")?;
    std::fs::write(
        workspace.join(".aioverload/changes.json"),
        serde_json::to_string(&json!({
            "changed": ["src/main.rs", "src/new.rs"],
            "deleted": ["src/old.rs"],
        }))?,
    )?;
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    let body = await_status(&stack, &alice.token, run_id, "succeeded").await?;
    // the ordering invariant: the first read that shows `succeeded`
    // already carries the change-set artifact
    let change_set = change_set_of(&stack, &body).await?;
    let engine = base64::engine::general_purpose::STANDARD;
    let files: std::collections::BTreeMap<&str, Vec<u8>> = change_set
        .files
        .iter()
        .map(|file| {
            (
                file.path.as_str(),
                engine.decode(&file.content_base64).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        files.get("src/main.rs").map(Vec::as_slice),
        Some(b"fn main() { println!(\"hi\"); }\n".as_slice()),
        "the modified file rides the change-set"
    );
    assert_eq!(
        files.get("src/new.rs").map(Vec::as_slice),
        Some(b"fn new() {}\n".as_slice()),
        "the added file rides the change-set"
    );
    assert_eq!(change_set.deletions, vec!["src/old.rs"]);
    change_set.validate().map_err(|e| format!("valid: {e}"))?;
    println!("1. happy path: seed extracted, pristine base, change-set recorded before succeeded");

    // --- 2. a SHA-256 mismatch fails the run before the agent starts ----
    let (seed_key, _) = store_snapshot(&stack, "tampered").await?;
    let destroys_before = stack.stubs.destroys.lock().unwrap().len();
    let (_run_id, body) = launch_with_failing_seed(
        &stack,
        &alice.token,
        json!({
            "seed_key": seed_key,
            "seed_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "change_set_path": ".aioverload/changes.json",
        }),
    )
    .await?;
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("hashes to"),
        "the failure names the hash mismatch: {error}"
    );
    assert!(
        body["session_id"].is_null(),
        "the harness never spawned: {body}"
    );
    // the launch destroyed the environment it created (the run never
    // recorded it: the spawn never happened)
    let mut attempt = 0;
    while stack.stubs.destroys.lock().unwrap().len() == destroys_before {
        attempt += 1;
        if attempt > 100 {
            return Err("the failed launch never destroyed its environment".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("2. tampered seed: failed at setup, no session, environment destroyed");

    // --- 3. a seed key outside the connector's prefix is refused --------
    let (_run_id, body) = launch_with_failing_seed(
        &stack,
        &alice.token,
        json!({
            "seed_key": "launcher/runs/not-a-snapshot.tar.gz",
            "seed_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "change_set_path": ".aioverload/changes.json",
        }),
    )
    .await?;
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("outside the"),
        "the failure names the prefix rule: {error}"
    );
    println!("3. prefix violation: refused before any object-store call");

    // --- 4. no object store configured: the named error -----------------
    let launcher = build_launcher(&stack, None)?;
    let launch_request = LaunchRequest {
        harness: "ours".to_string(),
        prompt: "implement the story".to_string(),
        profile: None,
        run_id: None,
        deployment: None,
        workspace: Some(WorkspaceSpec {
            seed_key: Some("connectors/github/snapshots/abc.tar.gz".to_string()),
            seed_sha256: Some("abc".to_string()),
            change_set_path: Some(".aioverload/changes.json".to_string()),
        }),
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let error = launcher
        .launch(&alice.token, alice.principal_id, &launch_request, None)
        .await
        .expect_err("the seed without an object store fails");
    assert!(
        error.to_string().contains("no artifacts object store"),
        "the failure names the missing object store: {error}"
    );
    println!("4. no object store: the launch fails with the named error");

    // --- 5. a missing manifest is a collect failure ---------------------
    let (run_id, _env_id, session_id) = launch_with_workspace(
        &stack,
        &alice.token,
        json!({ "change_set_path": ".aioverload/changes.json" }),
    )
    .await?;
    await_parked_turn(&stack, session_id).await;
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    let body = await_status(&stack, &alice.token, run_id, "failed").await?;
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("change-set collect failed"),
        "the failure names the collect: {error}"
    );
    println!("5. missing changes.json: failed with the collect diagnostic");

    // --- 6. a dangerous path in the manifest is a collect failure -------
    let (run_id, env_id, session_id) = launch_with_workspace(
        &stack,
        &alice.token,
        json!({ "change_set_path": ".aioverload/changes.json" }),
    )
    .await?;
    await_parked_turn(&stack, session_id).await;
    let workspace = workspace_of(&stack, env_id);
    std::fs::create_dir_all(workspace.join(".aioverload"))?;
    std::fs::write(
        workspace.join(".aioverload/changes.json"),
        serde_json::to_string(&json!({ "changed": ["../escape"], "deleted": [] }))?,
    )?;
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    let body = await_status(&stack, &alice.token, run_id, "failed").await?;
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("change-set collect failed"),
        "the failure names the collect: {error}"
    );
    println!("6. a `../` path: failed with the collect diagnostic");

    // --- 7. the empty change-set is honest ------------------------------
    let (run_id, env_id, session_id) = launch_with_workspace(
        &stack,
        &alice.token,
        json!({ "change_set_path": ".aioverload/changes.json" }),
    )
    .await?;
    await_parked_turn(&stack, session_id).await;
    let workspace = workspace_of(&stack, env_id);
    std::fs::create_dir_all(workspace.join(".aioverload"))?;
    std::fs::write(workspace.join(".aioverload/changes.json"), "{}")?;
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    let body = await_status(&stack, &alice.token, run_id, "succeeded").await?;
    let change_set = change_set_of(&stack, &body).await?;
    assert!(
        change_set.files.is_empty() && change_set.deletions.is_empty(),
        "a run that changed nothing records an empty change-set"
    );
    println!("7. empty change-set: succeeded with an empty artifact");

    // --- 8. the stop race: first-writer-wins, one destroy ----------------
    let (run_id, env_id, session_id) = launch_with_workspace(
        &stack,
        &alice.token,
        json!({ "change_set_path": ".aioverload/changes.json" }),
    )
    .await?;
    await_parked_turn(&stack, session_id).await;
    let workspace = workspace_of(&stack, env_id);
    std::fs::create_dir_all(workspace.join(".aioverload"))?;
    std::fs::create_dir_all(workspace.join("src"))?;
    std::fs::write(
        workspace.join(".aioverload/changes.json"),
        serde_json::to_string(&json!({ "changed": ["src/main.rs"], "deleted": [] }))?,
    )?;
    std::fs::write(
        workspace.join("src/main.rs"),
        "fn main() { /* stopped */ }\n",
    )?;
    let (status, body) = request(
        &stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {body}");
    // the monitor's racing finalize loses the terminal transition however
    // the collect interleaves: the run never shows `succeeded`
    let body = await_status(&stack, &alice.token, run_id, "stopped").await?;
    assert_eq!(body["status"].as_str(), Some("stopped"));
    await_destroy_attempts(&stack, env_id, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, body) = request(
        &stack,
        "GET",
        &format!("/v0/agents/{run_id}"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(
        body["status"].as_str(),
        Some("stopped"),
        "the run never resurrects to succeeded"
    );
    assert_eq!(destroy_attempts(&stack, env_id), 1, "exactly one destroy");
    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("8. stop race: stopped, never succeeded, one destroy");

    // --- 9. the NATS face carries the same hand-off ----------------------
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (seed_key, seed_sha256) = store_snapshot(&stack, "nats").await?;
    let run_id = Uuid::now_v7();
    let mut envelope = EventEnvelope::new(
        "workspace-tests",
        json!({
            "harness": "ours",
            "prompt": "implement the story",
            "workspace": {
                "seed_key": seed_key,
                "seed_sha256": seed_sha256,
                "change_set_path": ".aioverload/changes.json",
            },
        }),
    );
    envelope.id = run_id;
    envelope = envelope.with_correlation_id(run_id);
    let minter = IamMinter {
        iam_base: stack.iam_base.clone(),
        token: alice.token.clone(),
    };
    stack
        .bus
        .clone()
        .publish_command(
            &aioverload_events::command::command_subject(
                aioverload_launcher::commands::DOMAIN,
                aioverload_events::subject::Version::V0,
                aioverload_launcher::commands::KIND,
                run_id.to_string(),
                "create",
            )?,
            &envelope,
            &minter,
        )
        .await?;
    // the service-driven launch owns the environment with the service
    // principal; the seed extracts the same way
    let mut env_id = None;
    let mut session_id = None;
    for _ in 0..300 {
        if let Some(run) = stack.store.run(run_id).await?
            && let (Some(env), Some(session)) = (run.env_id, run.session_id)
        {
            env_id = Some(env);
            session_id = Some(session);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let env_id = env_id.expect("the run created an environment");
    let session_id = session_id.expect("the run spawned a session");
    let workspace = workspace_of(&stack, env_id);
    assert_eq!(
        std::fs::read_to_string(workspace.join("src/main.rs"))?,
        "fn main() {}\n",
        "the NATS-face seed extracted into the workspace root"
    );
    // the held turn parks while the "agent" writes its manifest
    await_parked_turn(&stack, session_id).await;
    std::fs::write(
        workspace.join(".aioverload/changes.json"),
        serde_json::to_string(&json!({ "changed": ["src/main.rs"], "deleted": [] }))?,
    )?;
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    let body = await_status(&stack, &alice.token, run_id, "succeeded").await?;
    let change_set = change_set_of(&stack, &body).await?;
    assert_eq!(
        change_set.files.len(),
        1,
        "the NATS-face collect recorded the file"
    );
    assert_eq!(change_set.files[0].path, "src/main.rs");
    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("9. NATS face: the same seed and collect hold over the durable command face");

    stack.teardown().await?;
    Ok(())
}
