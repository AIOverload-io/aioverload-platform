//! The real end-to-end integration test: one user, one launch, the whole
//! platform — no `StubSandbox`, no `StubHarness`. Two scenarios run the
//! same journey over the two own-harness transports:
//!
//! - **NATS** (the primary, ADR-0013): the session is created and the
//!   prompt sent over the harness's durable command face. The turn
//!   carries no caller bearer there (a command proof is never reused as
//!   an API bearer, and no durable bearer crosses the bus), so the `exec`
//!   tool refuses with its honest no-credential error — the
//!   per-deployment credential that would unblock it is not delivered.
//!   The scenario asserts the tool is called and refuses honestly (no
//!   proof file is written).
//! - **HTTP** (the documented alternative): the agent's bearer reaches
//!   the sandbox, so the `exec` tool really writes the proof in the
//!   container — the end-to-end tool proof the NATS face cannot deliver
//!   yet, asserted by the copy-out of `proof\n`.
//!
//! Both scenarios cover the session, the prompt, the events, the audit
//! trail, the artifacts and the teardown, and both clean up every
//! resource they create. The journey: a real human principal (alice,
//! exchanged through iam's own door) launches `ours` through the real
//! launcher API; the pipeline mints a real delegation over the real iam,
//! creates a real sandbox environment on the container engine (busybox,
//! real containers, real workspace volume), opens a session on the real
//! harness daemon, and the harness's agent loop runs a real turn over the
//! real rig streaming provider against a local fake OpenAI-compatible SSE
//! endpoint. The launcher records the run events, uploads the artifacts,
//! destroys the environment and closes the run.
//!
//! What is faked, honestly: only the model endpoint — a local SSE server
//! scripting the two replies; no external model is ever called. What is
//! not covered: wire S3 / bucket ACLs / SeaweedFS (the launcher artifacts
//! land in an in-memory store, the harness rollout log on a
//! `LocalFileSystem` directory — the `ObjectStore` trait is the same, the
//! backend configuration is not exercised), and the bridge.

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{
    ALICE_NAME, ALICE_PASSWORD, ANSWER_TEXT, BOB_NAME, BOB_PASSWORD, Container, FakeModel,
    IntegratedModel, PROOF_COMMAND, Stack, TestResult, boot_integrated_stack, env_leftovers,
    remove_container,
};

/// Everything a probe can fail with is a test failure; `None` means "not
/// yet, keep polling".
async fn poll<T>(
    what: &str,
    timeout: Duration,
    mut probe: impl AsyncFnMut() -> TestResult<Option<T>>,
) -> TestResult<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(value) = probe().await? {
            return Ok(value);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out after {timeout:?} waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// One expected audit row: the identifying fields plus the attribution the
/// delegation chain must carry.
struct AuditWant {
    action: &'static str,
    principal: Uuid,
    resource: Option<String>,
    kind: &'static str,
    /// The accountable delegator, when the caller acted through a chain.
    actor: Option<Uuid>,
    delegation: Option<Uuid>,
}

/// Polls iam's own audit query until every expected row landed — the
/// subscriber persists bus events asynchronously, so the read is polled
/// rather than asserted immediately.
async fn wait_for_audit(stack: &Stack, wants: &[AuditWant]) -> TestResult<()> {
    poll(
        "the full audit trail",
        Duration::from_secs(60),
        async || {
            let response = stack
                .client()
                // the trail holds the platform's decisions AND iam's own
                // (every guard's principal/delegation reads are audited
                // too), far past the query's default page — one big page
                .get(format!("{}/v0/audit?limit=500", stack.iam_base))
                .bearer_auth(&stack.admin.token)
                .send()
                .await?;
            if !response.status().is_success() {
                return Err(format!("iam's audit query failed: {}", response.status()).into());
            }
            let audit: Value = response.json().await?;
            let entries = audit["entries"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .clone();
            let mut missing = Vec::new();
            for want in wants {
                let found = entries.iter().any(|entry| {
                    if entry["action"].as_str() != Some(want.action)
                        || entry["principal_id"].as_str()
                            != Some(want.principal.to_string().as_str())
                        || entry["kind"].as_str() != Some(want.kind)
                    {
                        return false;
                    }
                    if let Some(resource) = &want.resource
                        && entry["resource"].as_str() != Some(resource.as_str())
                    {
                        return false;
                    }
                    let context = &entry["context"];
                    if let Some(actor) = want.actor
                        && context["actor_id"].as_str() != Some(actor.to_string().as_str())
                    {
                        return false;
                    }
                    if let Some(delegation) = want.delegation
                        && context["delegation_id"].as_str()
                            != Some(delegation.to_string().as_str())
                    {
                        return false;
                    }
                    true
                });
                if !found {
                    missing.push(want.action);
                }
            }
            if missing.is_empty() {
                return Ok(Some(()));
            }
            Ok(None)
        },
    )
    .await
}

/// The scenario: one real launch through the whole platform. Takes the
/// booted stack by reference so the caller owns the teardown order.
async fn scenario(
    stack: &Stack,
    model: &FakeModel,
    harness_transport: aioverload_launcher::config::HarnessTransport,
) -> TestResult<()> {
    let over_nats = matches!(
        harness_transport,
        aioverload_launcher::config::HarnessTransport::Nats
    );
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;

    // the lifecycle events must be collected before the launch publishes;
    // the subscription lives inside the collector task (the subscribed
    // stream borrows its bus and filter)
    let collected: Arc<std::sync::Mutex<Vec<(String, Value)>>> = Arc::default();
    let collected_for_task = collected.clone();
    let nats_url = stack.nats_url.clone();
    let collector = tokio::spawn(async move {
        let bus = match aioverload_events::EventBus::connect(nats_url.as_str()).await {
            Ok(bus) => bus,
            Err(error) => {
                eprintln!("the lifecycle collector cannot connect: {error}");
                return;
            }
        };
        let filter = match aioverload_events::SubjectFilter::new("*.v0.>") {
            Ok(filter) => filter,
            Err(error) => {
                eprintln!("the lifecycle filter is invalid: {error}");
                return;
            }
        };
        let mut lifecycle = match bus.subscribe::<Value>(&filter).await {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("the lifecycle subscription failed: {error}");
                return;
            }
        };
        while let Some(Ok(received)) = lifecycle.next().await {
            collected_for_task
                .lock()
                .expect("the collected events")
                .push((received.subject.to_string(), received.envelope.payload));
        }
    });

    // --- the launch: the user asks for an agent ------------------------
    let prompt = format!(
        "Write the word proof into /workspace/proof.txt in your environment, then confirm. \
         Do it by running exactly this: {PROOF_COMMAND}"
    );
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&json!({ "harness": "ours", "prompt": prompt }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the launch is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    // RunDto flattens the run record: its fields ride the top level
    let run = &dto;
    let run_id: Uuid = run["id"].as_str().expect("the run id").parse()?;
    let env_id: Uuid = run["env_id"].as_str().expect("the env id").parse()?;
    let session_id: Uuid = run["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    let agent_id: Uuid = run["agent_id"].as_str().expect("the agent id").parse()?;
    let delegation_id: Uuid = run["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    assert_eq!(run["status"].as_str(), Some("running"), "the run is live");

    // --- the turn: the exec tool is called inside the real environment --
    // the harness records the turn's events durably as they happen; the
    // launcher relays them once the turn's stream ends, so the mid-turn
    // read is the harness's own store. Over HTTP the tool really runs (the
    // agent's bearer reaches the sandbox); over NATS it refuses honestly
    // (no caller bearer) — both are asserted, never masked.
    let harness_store = stack
        .harness_store
        .clone()
        .expect("the integrated stack boots the real harness");
    let tool_result = poll(
        "the tool call and its result in the harness's session events",
        Duration::from_secs(240),
        async || {
            let events = harness_store.list_events(session_id).await?;
            let find = |kind: &str| {
                events.iter().find_map(|event| {
                    let wire = serde_json::to_value(&event.data).ok()?;
                    (wire["kind"] == kind).then_some(wire["data"].clone())
                })
            };
            // a failed turn surfaces here, not as a silent timeout
            if let Some(error) = find("error") {
                return Err(format!("the turn recorded an error event {error}").into());
            }
            let call = find("tool_call");
            let result = find("tool_result");
            let outcome_ok = if over_nats {
                // the honest NATS-face limitation: the turn carries no
                // caller bearer, so the sandbox tool refuses
                result.as_ref().is_some_and(|result| {
                    result["is_error"] == true
                        && result["output"]
                            .as_str()
                            .is_some_and(|output| output.contains("no verified caller token"))
                })
            } else {
                // the HTTP face: the tool really runs, exit code 0
                result.as_ref().is_some_and(|result| {
                    result["is_error"] != true
                        && result["output"]
                            .as_str()
                            .is_some_and(|output| output.contains("exit code: 0"))
                })
            };
            match (call, result) {
                (Some(call), Some(result))
                    if call["tool"] == "exec"
                        && call["arguments"]["cmd"] == json!(["sh", "-c", PROOF_COMMAND])
                        && result["tool"] == "exec"
                        && outcome_ok =>
                {
                    Ok(Some((call, result)))
                }
                _ => Ok(None),
            }
        },
    )
    .await?;
    if over_nats {
        println!(
            "the exec tool was called and refused honestly (no caller bearer on the NATS face): {}",
            tool_result.1["output"]
        );
    } else {
        println!(
            "the exec tool ran in the environment: {} -> {}",
            tool_result.0, tool_result.1["output"]
        );
    }

    // --- the environment is live; the proof exists only over HTTP -------
    // the model's second round is gated, so the env outlives this read
    let sandbox =
        aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, &alice.token)?;
    let env = sandbox.get_env(env_id).await?;
    assert!(
        matches!(
            env.status,
            aioverload_sandbox::orchestrator::EnvStatus::Ready
        ),
        "the env is live: {env:?}"
    );
    let copy = sandbox
        .copy_out(env_id, vec!["proof.txt".to_string()])
        .await;
    if over_nats {
        assert!(
            copy.is_err(),
            "no proof file: the NATS-face tool could not write it (the per-deployment credential is not delivered)"
        );
    } else {
        let files = copy.expect("the copy-out succeeds over HTTP");
        assert_eq!(files.len(), 1, "one file copies out: {files:?}");
        let proof = base64::engine::general_purpose::STANDARD.decode(&files[0].content_base64)?;
        assert_eq!(
            String::from_utf8_lossy(&proof),
            "proof\n",
            "the exec tool really wrote the proof in the container"
        );
    }

    // --- release the model's final answer, let the run close -----------
    model.answer_the_text();
    let final_dto = poll("the run to succeed", Duration::from_secs(120), async || {
        let response = stack
            .client()
            .get(format!("{}/v0/agents/{run_id}", stack.launcher_base))
            .bearer_auth(&alice.token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "the owner reads her run"
        );
        let dto: Value = response.json().await?;
        Ok((dto["status"].as_str() == Some("succeeded")).then_some(dto))
    })
    .await?;
    println!("the run succeeded; alice (the owner) reads it all along");

    // the recorded run carries the whole turn vocabulary
    let events = stack.store.replay(run_id, 0).await?;
    let kinds: Vec<&str> = events
        .iter()
        .map(|sequenced| sequenced.event.kind.as_str())
        .collect();
    for expected in ["tool_call", "tool_result", "agent_message"] {
        assert!(
            kinds.contains(&expected),
            "the run records a `{expected}` event: {kinds:?}"
        );
    }
    let message = events
        .iter()
        .find(|sequenced| sequenced.event.kind == "agent_message")
        .expect("the agent message");
    assert_eq!(message.event.data["content"], ANSWER_TEXT);

    // --- the ownership matrix: bob is denied, and the deny is audited --
    let denied = stack
        .client()
        .get(format!("{}/v0/agents/{run_id}", stack.launcher_base))
        .bearer_auth(&bob.token)
        .send()
        .await?;
    assert_eq!(
        denied.status(),
        reqwest::StatusCode::FORBIDDEN,
        "bob reads nothing of alice's run"
    );

    // --- the environment died with the run: nothing managed is left on
    // the engine. The guarded read routes deny fail-closed once the
    // resource is unknown to the resolver (the platform's posture), so
    // the disappearance is asserted at the engine itself — containers,
    // networks and volumes alike
    poll(
        "the environment's disappearance from the engine",
        Duration::from_secs(60),
        async || {
            let leftovers = env_leftovers(&stack.docker, env_id).await?;
            Ok(leftovers.is_empty().then_some(leftovers))
        },
    )
    .await?;
    println!("the environment left nothing on the engine");

    // --- the model side: two real streaming requests, tools declared ----
    let requests = poll(
        "the second model request",
        Duration::from_secs(30),
        async || Ok((model.requests().len() >= 2).then_some(model.requests())),
    )
    .await?;
    assert_eq!(requests.len(), 2, "exactly two model round-trips");
    let tools = requests[0]["tools"].as_array().cloned().unwrap_or_default();
    assert!(
        tools.iter().any(|tool| tool["name"] == "exec"),
        "the session's declared tools reach the model: {tools:?}"
    );

    // --- the audit trail: every leg of the journey, attributed ----------
    let mut wants = vec![
        AuditWant {
            action: "launcher.agents.create",
            principal: alice.principal_id,
            resource: None,
            kind: "allow",
            actor: None,
            delegation: None,
        },
        AuditWant {
            action: "launcher.agents.read",
            principal: alice.principal_id,
            resource: Some(format!("LauncherRun::{run_id}")),
            kind: "allow",
            actor: None,
            delegation: None,
        },
        AuditWant {
            action: "launcher.agents.read",
            principal: bob.principal_id,
            resource: Some(format!("LauncherRun::{run_id}")),
            kind: "deny",
            actor: None,
            delegation: None,
        },
        AuditWant {
            action: "sandbox.envs.create",
            principal: alice.principal_id,
            // the create contract's resource is the literal `new` —
            // the concrete id does not exist at decision time
            resource: Some("SandboxEnv::new".to_string()),
            kind: "allow",
            actor: None,
            delegation: None,
        },
        AuditWant {
            action: "sandbox.envs.destroy",
            principal: stack.admin.principal_id,
            resource: Some(format!("SandboxEnv::{env_id}")),
            kind: "allow",
            actor: None,
            delegation: None,
        },
        AuditWant {
            action: "harness.sessions.create",
            principal: agent_id,
            // over NATS the session id is caller-generated and rides the
            // command subject (the audited resource is the concrete id);
            // over HTTP the create contract's resource is the literal `new`
            resource: Some(if over_nats {
                format!("HarnessSession::{session_id}")
            } else {
                "HarnessSession::new".to_string()
            }),
            kind: "allow",
            actor: Some(alice.principal_id),
            delegation: Some(delegation_id),
        },
        AuditWant {
            action: "harness.sessions.message",
            principal: agent_id,
            resource: Some(format!("HarnessSession::{session_id}")),
            kind: "allow",
            actor: Some(alice.principal_id),
            delegation: Some(delegation_id),
        },
        AuditWant {
            action: "harness.tool.exec",
            // the tool gate decides for the guard-substituted principal
            // (the delegator) and names it as both the principal and
            // the actor; the agent's identity rides the route rows
            principal: alice.principal_id,
            resource: Some("HarnessTool::exec".to_string()),
            kind: "allow",
            actor: Some(alice.principal_id),
            delegation: None,
        },
    ];
    if !over_nats {
        // over HTTP the exec tool really reaches the sandbox; over NATS it
        // refuses before (no caller bearer), so no such row exists
        wants.push(AuditWant {
            action: "sandbox.envs.exec",
            principal: agent_id,
            resource: Some(format!("SandboxEnv::{env_id}")),
            kind: "allow",
            actor: Some(alice.principal_id),
            delegation: Some(delegation_id),
        });
    }
    wait_for_audit(stack, &wants).await?;
    println!("the audit trail carries every leg, agent and delegator attributed");

    // --- the artifacts: the run's logs in the launcher's store ----------
    let artifacts = final_dto["artifacts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(artifacts.len(), 2, "the run's two logs: {artifacts:?}");
    let kinds: Vec<&str> = artifacts
        .iter()
        .filter_map(|artifact| artifact["kind"].as_str())
        .collect();
    for expected in ["output-log", "event-log"] {
        assert!(
            kinds.contains(&expected),
            "a `{expected}` artifact: {kinds:?}"
        );
    }
    use aioverload_shared::object_store::{ObjectStore, ObjectStoreExt};
    let listed = stack
        .object_store
        .list(Some(&aioverload_shared::object_store::path::Path::from(
            format!("test/runs/{run_id}").as_str(),
        )))
        .collect::<Vec<_>>()
        .await;
    assert_eq!(listed.len(), 2, "both artifacts are in the store");
    for meta in listed {
        let location = meta?.location;
        let body = stack.object_store.get(&location).await?.bytes().await?;
        assert!(!body.is_empty(), "the artifact `{location}` has content");
        if location.as_ref().contains("event-log") {
            let text = String::from_utf8_lossy(&body);
            for expected in ["tool_call", "tool_result"] {
                assert!(
                    text.contains(expected),
                    "the event log records the {expected}: {text}"
                );
            }
        }
    }

    // --- the rollout: the harness's own session log on disk -------------
    let rollout_dir = stack
        .rollout_dir
        .clone()
        .expect("the integrated stack boots a rollout log");
    let rollout_session = rollout_dir
        .join("sessions")
        .join(session_id.to_string())
        .join("rollout");
    let entries = std::fs::read_dir(&rollout_session).map_err(|e| {
        format!(
            "the rollout log `{}` cannot be read: {e}",
            rollout_session.display()
        )
    })?;
    let mut kinds = Vec::new();
    for entry in entries {
        let body: Value = serde_json::from_slice(&std::fs::read(entry?.path())?)?;
        kinds.push(
            body["kind"]
                .as_str()
                .expect("the rollout entry's kind")
                .to_string(),
        );
    }
    for expected in ["tool_call", "tool_result", "agent_message"] {
        assert!(
            kinds.iter().any(|kind| kind == expected),
            "the rollout records a `{expected}` event: {kinds:?}"
        );
    }
    println!("the rollout log holds the turn: {kinds:?}");

    // --- the lifecycle events on the bus: the right ids -----------------
    tokio::time::sleep(Duration::from_millis(500)).await;
    collector.abort();
    let collected = collected.lock().expect("the collected events").clone();
    let find = |subject: &str| {
        collected
            .iter()
            .find(|(seen, _)| seen == subject)
            .map(|(_, payload)| payload.clone())
            .unwrap_or_else(|| {
                panic!("the lifecycle event `{subject}` is published: {collected:?}")
            })
    };
    let launched = find("agent.v0.launched");
    assert_eq!(launched["agent_id"], agent_id.to_string());
    assert_eq!(launched["env_id"], env_id.to_string());
    assert_eq!(launched["launched_by"], alice.principal_id.to_string());
    let started = find("session.v0.started");
    assert_eq!(started["session_id"], session_id.to_string());
    assert_eq!(started["principal_id"], alice.principal_id.to_string());
    let completed = find("run.v0.completed");
    assert_eq!(completed["run_id"], run_id.to_string());
    assert_eq!(completed["session_id"], session_id.to_string());
    assert_eq!(completed["outcome"], "succeeded");

    println!("no managed resource is left on the engine");
    Ok(())
}

/// The full real launch over the NATS own-harness leg (the primary
/// transport): the exec tool refuses honestly (no caller bearer), the rest
/// of the journey holds.
#[tokio::test]
async fn a_real_user_launch_runs_the_whole_platform_over_nats() -> TestResult<()> {
    run_integrated(aioverload_launcher::config::HarnessTransport::Nats).await
}

/// The full real launch over the documented HTTP own-harness leg: the
/// exec tool really writes the proof in the container — the end-to-end
/// tool proof the NATS face cannot deliver yet.
#[tokio::test]
async fn a_real_user_launch_runs_the_whole_platform_over_http() -> TestResult<()> {
    run_integrated(aioverload_launcher::config::HarnessTransport::Http).await
}

/// Boots the whole real stack with the chosen own-harness transport, runs
/// the scenario, tears everything down — and proves the engine is clean
/// on the success path (the same `Drop` guard covers a panicking
/// scenario).
async fn run_integrated(
    harness_transport: aioverload_launcher::config::HarnessTransport,
) -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let model = FakeModel::start("itest-model").await?;
    let boot = boot_integrated_stack(
        &docker,
        &mut started,
        &IntegratedModel {
            base_url: model.base.clone(),
            profile_id: "itest-local".to_string(),
            model: "itest-model".to_string(),
        },
        // the integrated test drives the sandbox over HTTP; the NATS
        // sandbox leg has its own proof in the command-face suite
        aioverload_launcher::config::SandboxTransport::Http,
        harness_transport,
    )
    .await;
    let stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            model.task.abort();
            return Err(error);
        }
    };
    // the names for the post-teardown zero proof; the stack owns the
    // containers until its Drop removes them
    let engine = stack.docker.clone();
    let names: Vec<String> = stack
        .containers
        .iter()
        .map(|container| container.name.clone())
        .collect();
    let rollout_dir = stack.rollout_dir.clone();

    let result = scenario(&stack, &model, harness_transport).await;
    let teardown = stack.teardown().await;
    model.task.abort();
    teardown?;
    result?;
    common::assert_containers_gone(&engine, &names).await;
    if let Some(dir) = rollout_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
    println!("the whole platform ran one real launch, end to end");
    Ok(())
}
