//! The adapter and pipeline tests: recorded CLI output parses into events
//! (the unit side), and a fake ACP harness launches end to end through the
//! whole pipeline — the stub sandbox executing the runner script and the
//! fake agent for real on the host, the ACP driver correlating the session
//! id, the events landing in the store and on the bus, the artifacts in the
//! object store, the environment destroyed on exit.
//!
//! The stubs sit at the HTTP boundary (the real `SandboxClient` and the
//! real `HarnessApiClient` drive them); the ours-harness scenario is gated
//! on the real harness landing (the stub speaks the contract the harness
//! is being built against).
//!
//! **Unix-only, by design.** These tests execute real `sh` runner fakes on
//! the host (marked executable through `std::os::unix::fs::PermissionsExt`),
//! so this file is `#![cfg(unix)]` and compiles to zero tests on Windows —
//! the lib, guard and doctests suites still run there. Local-test policy:
//! on Windows, run this file under WSL (or in CI, Ubuntu); every other
//! suite runs natively on Windows.

#![cfg(unix)]

mod common;

use common::*;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// Writes the fake harness scripts and makes them executable.
fn write_fakes(dir: &std::path::Path) -> TestResult<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let scripts = [
        (
            "fake-acp.sh",
            r##"#!/bin/sh
# a minimal ACP agent: initialize, session/new, session/prompt over stdio
line_number=0
session=""
prompt_id=""
while IFS= read -r line; do
    line_number=$((line_number + 1))
    case "$line" in
        *'"method":"initialize"'*)
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{}}}'
            ;;
        *'"method":"session/new"'*)
            session="sess-fake-1234"
            printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"sess-fake-1234"}}'
            ;;
        *'"method":"session/prompt"'*)
            printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-fake-1234","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"the fake agent says hello"},"messageId":"m1"}}}'
            printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
            break
            ;;
    esac
done
"##,
        ),
        (
            "fake-claude.sh",
            r##"#!/bin/sh
# a minimal claude stream-json emitter: one assistant item, then the result
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"text","text":"the fake claude answers"}]},"session_id":"fake-claude-session"}'
printf '%s\n' '{"type":"result","subtype":"success","result":"done","usage":{"input_tokens":11,"output_tokens":7}}'
"##,
        ),
        (
            "fake-pi.sh",
            r##"#!/bin/sh
# a minimal pi rpc agent: echoes the event model then answers the request
printf '%s\n' '{"type":"session","id":"pi-fake-session"}'
printf '%s\n' '{"type":"agent_start"}'
printf '%s\n' '{"type":"message_delta","text":"the fake pi streams"}'
printf '%s\n' '{"type":"tool_execution","tool":"bash","args":"ls","duration_ms":3}'
printf '%s\n' '{"type":"usage","input_tokens":2,"output_tokens":4}'
printf '%s\n' '{"type":"agent_end"}'
while IFS= read -r line; do
    printf '%s\n' "$line"
done
# past stdin EOF the agent stays live — the run keeps running until
# the stop destroys the environment and takes the process with it
sleep 300
"##,
        ),
    ];
    for (name, body) in scripts {
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path)?;
        file.write_all(body.as_bytes())?;
        let mut permissions = std::fs::metadata(&path)?.permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions)?;
    }
    Ok(())
}

/// One request through the guarded launcher API.
async fn request(
    stack: &Stack,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut builder = stack
        .client()
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{}", stack.launcher_base, path),
        )
        .bearer_auth(token);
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

/// Polls until a run reaches the expected status.
async fn await_status(stack: &Stack, token: &str, run_id: Uuid, want: &str) -> TestResult<Value> {
    let mut last = serde_json::json!({});
    for _ in 0..300 {
        let (status, body) =
            request(stack, "GET", &format!("/v0/agents/{run_id}"), token, None).await;
        assert_eq!(status, reqwest::StatusCode::OK, "the run reads: {body}");
        if body["status"].as_str() == Some(want) {
            return Ok(body);
        }
        last = body;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let events = stack.store.replay(run_id, 0).await.unwrap_or_default();
    panic!("the run never reached `{want}`: {last} events: {events:?}");
}

/// Launches a run and sees the whole pipeline through: delegation minted,
/// environment created and provisioned, harness spawned, events streamed
/// and recorded, artifacts uploaded, environment destroyed, the bus told.
#[tokio::test]
async fn a_fake_acp_harness_launches_end_to_end() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    let fakes_dir = std::env::temp_dir().join(format!("launcher-fakes-{}", std::process::id()));
    std::fs::create_dir_all(&fakes_dir)?;
    write_fakes(&fakes_dir)?;

    let mut started: Vec<Container> = Vec::new();
    // serve_commands = false: the adapter suites predate the command face
    // and drive everything over HTTP
    let boot = boot_stack(&docker, &mut started, Some(&fakes_dir), false).await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = acp_scenario(&mut stack).await;
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    Ok(())
}

/// The fake ACP launch: the whole pipeline against the stubs.
async fn acp_scenario(stack: &mut Stack) -> TestResult<()> {
    let alice = stack
        .exchange_password("alice", "launcher-test-alice")
        .await?;
    let admin = stack.admin.token.clone();

    // the bus hears the lifecycle events
    let bus = aioverload_events::EventBus::connect(stack.nats_url.as_str()).await?;
    let launched_filter = aioverload_events::subject::SubjectFilter::new("agent.v0.launched")?;
    let completed_filter = aioverload_events::subject::SubjectFilter::new("run.v0.completed")?;
    let mut launched = bus
        .subscribe::<aioverload_events::lifecycle::AgentLaunched>(&launched_filter)
        .await?;
    let mut completed = bus
        .subscribe::<aioverload_events::lifecycle::RunCompleted>(&completed_filter)
        .await?;

    // subscribe to the live output before the launch, as the bridge will
    let (status, body) = request(
        stack,
        "POST",
        "/v0/agents",
        &alice.token,
        Some(json!({ "harness": "fake-acp", "prompt": "say the thing" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the launch is accepted: {body}"
    );
    let run_id: Uuid = body["id"].as_str().expect("the run id").parse()?;
    assert_eq!(
        body["harness_kind"].as_str(),
        Some("acp"),
        "the catalog entry's kind drove the dispatch"
    );
    assert!(
        body["agent_id"].is_string(),
        "the delegation was minted: {body}"
    );
    assert!(body["env_id"].is_string(), "the environment was created");

    // the run reaches its terminal state
    let final_run = await_status(stack, &alice.token, run_id, "succeeded").await?;
    assert_eq!(final_run["exit_code"].as_i64(), Some(0), "{final_run}");

    // the events recorded: the ACP transcript parsed onto the taxonomy
    let events = stack.store.replay(run_id, 0).await?;
    let kinds: Vec<&str> = events.iter().map(|e| e.event.kind.as_str()).collect();
    assert!(
        kinds.contains(&"thread.started"),
        "the session response opened the thread: {kinds:?}"
    );
    assert!(
        kinds.contains(&"item.updated"),
        "the message chunk became an item delta: {kinds:?} events: {events:?}"
    );
    assert!(
        kinds.contains(&"turn.completed"),
        "the prompt response closed the turn: {kinds:?}"
    );
    assert!(
        kinds.contains(&"exit"),
        "the harness exit is recorded: {kinds:?}"
    );
    let message = events
        .iter()
        .find(|e| e.event.kind == "item.updated")
        .expect("the message delta");
    assert_eq!(
        message.event.data["text"].as_str(),
        Some("the fake agent says hello"),
        "the ACP wire text rode through the driver's correlation"
    );

    // the output route streams the recorded events (the durable replay)
    let response = stack
        .client()
        .get(format!("{}/v0/agents/{run_id}/output", stack.launcher_base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await?;
    assert!(
        body.contains("item.updated"),
        "the SSE frames carry the events: {body}"
    );

    // the artifacts landed in the object store and are recorded — they
    // upload after the terminal transition (the finalize uploads, then
    // tears down), so poll for them instead of assuming the ordering
    let mut artifacts = Vec::new();
    for _ in 0..100 {
        artifacts = stack.store.artifacts(run_id).await?;
        if artifacts.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let kinds: Vec<&str> = artifacts.iter().map(|a| a.kind.as_str()).collect();
    assert!(
        kinds.contains(&"output-log"),
        "the raw protocol log: {kinds:?}"
    );
    assert!(
        kinds.contains(&"event-log"),
        "the normalized event log: {kinds:?}"
    );

    // the environment was destroyed on exit: the stub workspace is gone —
    // the teardown lands after the status flips, so wait for it
    let env_id: Uuid = final_run["env_id"].as_str().expect("the env id").parse()?;
    await_workspace_gone(stack, env_id).await;

    // the bus heard both lifecycle events
    let launched_event = tokio::time::timeout(std::time::Duration::from_secs(10), launched.next())
        .await
        .expect("the launched event arrives")
        .expect("the subscriber lives")?;
    assert_eq!(launched_event.envelope.payload.harness, "fake-acp");
    assert_eq!(
        launched_event.envelope.payload.launched_by,
        alice.principal_id
    );
    let completed_event =
        tokio::time::timeout(std::time::Duration::from_secs(10), completed.next())
            .await
            .expect("the completed event arrives")
            .expect("the subscriber lives")?;
    assert_eq!(completed_event.envelope.payload.run_id, run_id);
    assert_eq!(
        completed_event.envelope.payload.outcome,
        aioverload_events::lifecycle::RunOutcome::Succeeded
    );

    // the stop of an already-terminal run keeps the terminal state
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        &admin,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"].as_str(), Some("succeeded"), "no reopening");
    let _ = stack;
    Ok(())
}

/// The ours-harness session-API launch (against the stub, per the plan
/// contract; the real-harness end-to-end is gated on its landing) and the
/// curated claude adapter, both through the same pipeline.
#[tokio::test]
async fn the_ours_session_api_and_the_curated_claude_adapter_launch() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    let fakes_dir = std::env::temp_dir().join(format!("launcher-fakes-2-{}", std::process::id()));
    std::fs::create_dir_all(&fakes_dir)?;
    write_fakes(&fakes_dir)?;

    let mut started: Vec<Container> = Vec::new();
    // serve_commands = false: the adapter suites predate the command face
    // and drive everything over HTTP
    let boot = boot_stack(&docker, &mut started, Some(&fakes_dir), false).await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = ours_and_claude_scenario(&mut stack).await;
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    Ok(())
}

/// The ours launch (the stub harness session API) and the curated claude
/// launch (the fake CLI's stream-json output).
async fn ours_and_claude_scenario(stack: &mut Stack) -> TestResult<()> {
    let alice = stack
        .exchange_password("alice", "launcher-test-alice")
        .await?;

    // --- ours: the session API stub, the vocabulary native -------------
    let (status, body) = request(
        stack,
        "POST",
        "/v0/agents",
        &alice.token,
        Some(json!({ "harness": "ours", "prompt": "run the task" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the ours launch is accepted: {body}"
    );
    let ours_id: Uuid = body["id"].as_str().expect("the run id").parse()?;
    assert!(
        body["session_id"].is_string(),
        "the session was created: {body}"
    );
    let final_run = await_status(stack, &alice.token, ours_id, "succeeded").await?;
    assert_eq!(final_run["status"].as_str(), Some("succeeded"));
    let events = stack.store.replay(ours_id, 0).await?;
    let kinds: Vec<&str> = events.iter().map(|e| e.event.kind.as_str()).collect();
    assert!(
        kinds.contains(&"message"),
        "the stub's user message: {kinds:?}"
    );
    assert!(
        kinds.contains(&"agent_message"),
        "the stub's answer: {kinds:?}"
    );
    assert!(kinds.contains(&"exit"), "the stub's completion: {kinds:?}");

    // --- claude: the curated stream-json adapter ----------------------
    let (status, body) = request(
        stack,
        "POST",
        "/v0/agents",
        &alice.token,
        Some(json!({ "harness": "fake-claude", "prompt": "answer the thing" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the claude launch is accepted: {body}"
    );
    let claude_id: Uuid = body["id"].as_str().expect("the run id").parse()?;
    assert_eq!(body["harness_kind"].as_str(), Some("claude-cli"));
    await_status(stack, &alice.token, claude_id, "succeeded").await?;
    let events = stack.store.replay(claude_id, 0).await?;
    let item = events
        .iter()
        .find(|e| e.event.kind == "item.completed")
        .expect("the assistant message");
    assert_eq!(
        item.event.data["text"].as_str(),
        Some("the fake claude answers")
    );
    assert_eq!(item.event.data["item_type"].as_str(), Some("agent_message"));
    assert!(
        events.iter().any(|e| e.event.kind == "usage"),
        "the result's usage parsed"
    );

    // --- stop: a live run stops and its environment dies ---------------
    // a pi launch that blocks on its stdin reader (the fake pi keeps
    // reading), then a stop destroys its environment
    let (status, body) = request(
        stack,
        "POST",
        "/v0/agents",
        &alice.token,
        Some(json!({ "harness": "fake-pi", "prompt": "stream the thing" })),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the pi launch is accepted: {body}"
    );
    let pi_id: Uuid = body["id"].as_str().expect("the run id").parse()?;
    // the run is running (the fake pi echoes its event model, then blocks)
    await_status(stack, &alice.token, pi_id, "running").await?;
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{pi_id}/stop"),
        &alice.token,
        None,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "alice stops her own run: {body}"
    );
    assert_eq!(body["status"].as_str(), Some("stopped"));
    let env_id: Uuid = body["env_id"].as_str().expect("the env id").parse()?;
    assert!(
        stack.workspaces.lock().unwrap().get(&env_id).is_none(),
        "the stopped run's environment was destroyed"
    );
    let _ = stack;
    Ok(())
}
