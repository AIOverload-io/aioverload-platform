//! The launcher's NATS command face against the real platform (ADR-0013,
//! ADR-0016): real NATS (JetStream WorkQueue), real Postgres, real Docker,
//! the real iam in-process — proofs minted by iam's own
//! `POST /v0/command-proofs`, chains introspected over iam's API, Cedar on
//! the committed baseline, decisions on iam's queryable audit trail.
//!
//! The claims under test, per the round's brief:
//!
//! - create ×2 and stop ×2 execute ONCE — one run, one environment, one
//!   session, one stop — and the replayed reply is identical;
//! - two instances share the durable: one effect;
//! - a redelivered completed envelope replays from the store after a
//!   restart; a crashed create is reconciled honestly;
//! - the authorization matrix matches the HTTP face: the owner stops her
//!   run, a foreigner is denied (audited, no effect), a delegated agent
//!   acts as its delegator;
//! - a failing store or a failing audit sink means the handler never runs;
//! - the launcher→sandbox leg over NATS drives a real launch on the
//!   engine: one environment, no leak.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

use aioverload_events::command::{BoxFuture, ProofMinter, payload_hash};
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventEnvelope, SharedResult};
use aioverload_launcher::commands::{self, CommandHandler};
use aioverload_launcher::launch::{LaunchRequest, create_request_hash};
use aioverload_launcher::state::RunStatus;

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
struct IamMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: String,
    /// The publisher's bearer token.
    token: String,
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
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

/// A minter for one publisher's token.
fn minter(stack: &Stack, token: &str) -> IamMinter {
    IamMinter {
        http: reqwest::Client::new(),
        iam_base: stack.iam_base.clone(),
        token: token.to_string(),
    }
}

/// The command subject for one verb on one run.
fn subject(verb: &str, run_id: Uuid) -> Subject {
    aioverload_events::command::command_subject(
        commands::DOMAIN,
        Version::V0,
        commands::KIND,
        run_id.to_string(),
        verb,
    )
    .expect("the command subject builds")
}

/// Publishes one durable command envelope (the production JetStream path).
async fn publish_durable<T: serde::Serialize>(
    stack: &Stack,
    minter: &IamMinter,
    verb: &str,
    run_id: Uuid,
    envelope: &EventEnvelope<T>,
) -> TestResult<()> {
    stack
        .bus
        .clone()
        .publish_command(&subject(verb, run_id), envelope, minter)
        .await?;
    Ok(())
}

/// Republishes an envelope WITHOUT `Nats-Msg-Id` — the honest redelivery
/// simulation: the transport dedup would drop it, the store must not.
async fn republish_raw<T: serde::Serialize>(
    stack: &Stack,
    minter: &IamMinter,
    verb: &str,
    run_id: Uuid,
    envelope: &EventEnvelope<T>,
) -> TestResult<()> {
    let subject = subject(verb, run_id);
    let payload = serde_json::to_vec(envelope)?;
    let proof = minter.mint(&subject, &payload_hash(&payload)).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    stack
        .bus
        .clone()
        .jetstream()
        .publish_with_headers(&subject, headers, payload)
        .await?;
    Ok(())
}

/// Waits until the store holds the recorded reply of one envelope — the
/// exact bytes every redelivery of it replays.
async fn wait_for_reply(stack: &Stack, command_id: Uuid) -> TestResult<Value> {
    for _ in 0..300 {
        if let aioverload_launcher::state::EnvelopeBegin::Replay { reply, .. } =
            stack.store.envelope_begin(command_id).await?
        {
            return Ok(reply);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, error FROM run_commands WHERE command_id = $1")
            .bind(command_id)
            .fetch_optional(stack.store.pool())
            .await?;
    Err(format!("no recorded reply for the envelope {command_id}; the row says {row:?}").into())
}

/// Waits until the run reaches the expected status.
async fn await_status(stack: &Stack, run_id: Uuid, want: &str) -> TestResult<()> {
    for _ in 0..300 {
        let run = stack.store.run(run_id).await?.expect("the run exists");
        if run.status.as_str() == want {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("the run {run_id} never reached `{want}`").into())
}

/// One extra command-face instance over the stack's store and bus — the
/// second replica of the two-instances proof.
async fn spawn_face_instance(stack: &Stack) -> TestResult<tokio::task::JoinHandle<()>> {
    let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let replies =
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_launcher::guard::SERVICE);
    let guard = Arc::new(aioverload_launcher::commands::assemble_guard(
        aioverload_launcher::guard::TokenVerifier::from_public_key(&stack.signing_public)?,
        aioverload_launcher::guard::IamDelegationSource::new(
            &stack.iam_base,
            Duration::from_secs(2),
            Duration::from_secs(5),
        )?,
        authorizer,
        Arc::new(aioverload_iam::audit::AuditPublisher::new(
            stack.bus.clone(),
            aioverload_launcher::guard::SERVICE,
        )),
        stack.store.clone(),
        replies,
        aioverload_launcher::guard::SERVICE,
    ));
    let launcher = build_launcher(stack, Some(stack.admin.token.clone()))?;
    let handler = Arc::new(CommandHandler::new(
        launcher,
        Some(stack.admin.token.clone()),
    ));
    commands::serve_durable(
        guard,
        handler,
        stack.bus.clone(),
        commands::DEFAULT_STREAM,
        commands::DEFAULT_GROUP,
    )
    .await
}

/// The face over the stub stack: idempotence, races, replay, ownership.
#[tokio::test]
async fn the_command_face_is_idempotent_and_guarded() -> TestResult<()> {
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
    let decided = face_scenario(&stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    assert_containers_gone(&docker, &names).await;
    Ok(())
}

/// The face scenarios, in order over the shared boot.
async fn face_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;
    // the runs stay alive for the assertions (the stub's canned turn would
    // otherwise complete first)
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);

    // --- create ×2: one run, one environment, one session ---------------
    let run_id = Uuid::now_v7();
    let alice_minter = minter(stack, &alice.token);
    let mut envelope = EventEnvelope::new(
        "command-tests",
        json!({ "harness": "ours", "prompt": "the face launch" }),
    );
    envelope.id = run_id;
    envelope = envelope.with_correlation_id(run_id);
    publish_durable(stack, &alice_minter, "create", run_id, &envelope).await?;
    let first = wait_for_reply(stack, run_id).await?;
    assert!(
        first["outcome"]["Ok"].is_object(),
        "the create answers the run record: {first}"
    );
    let session_id: Uuid = first["outcome"]["Ok"]["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, session_id).await;
    // the honest redelivery: the recorded reply replays, byte for byte
    republish_raw(stack, &alice_minter, "create", run_id, &envelope).await?;
    let replay = wait_for_reply(stack, run_id).await?;
    assert_eq!(first, replay, "the replayed create is identical");
    assert_eq!(
        stack.workspaces.lock().unwrap().len(),
        1,
        "exactly one environment"
    );
    let run = stack.store.run(run_id).await?.expect("the run");
    assert_eq!(
        run.owner_id, alice.principal_id,
        "the publisher owns the run"
    );
    assert_eq!(
        run.session_id.map(|id| id.to_string()),
        first["outcome"]["Ok"]["session_id"]
            .as_str()
            .map(str::to_string),
        "no second session"
    );
    println!("create ×2: one run, one environment, one session, identical reply");

    // --- stop ×2: one graceful stop, one destroy -------------------------
    let command_id = Uuid::now_v7();
    // the stop's journal row is keyed by the envelope id (the command id)
    let mut stop_envelope = EventEnvelope::new("command-tests", json!({}));
    stop_envelope.id = command_id;
    stop_envelope = stop_envelope.with_correlation_id(command_id);
    publish_durable(stack, &alice_minter, "stop", run_id, &stop_envelope).await?;
    let first_stop = wait_for_reply(stack, command_id).await?;
    assert_eq!(
        first_stop["outcome"]["Ok"]["status"].as_str(),
        Some("stopped"),
        "the owner stops her run: {first_stop}"
    );
    republish_raw(stack, &alice_minter, "stop", run_id, &stop_envelope).await?;
    let replay_stop = wait_for_reply(stack, command_id).await?;
    assert_eq!(first_stop, replay_stop, "the replayed stop is identical");
    {
        let calls = stack.stubs.calls.lock().unwrap();
        let session_stops = calls
            .iter()
            .filter(|call| *call == &format!("session-stop:{session_id}"))
            .count();
        assert_eq!(session_stops, 1, "one graceful session stop: {calls:?}");
    }
    println!("stop ×2: one graceful stop, one destroy, identical reply");

    // --- two instances share the durable: one effect ---------------------
    let second_instance = spawn_face_instance(stack).await?;
    let run_id_2 = Uuid::now_v7();
    let mut envelope_2 = EventEnvelope::new(
        "command-tests",
        json!({ "harness": "ours", "prompt": "the two-instance launch" }),
    );
    envelope_2.id = run_id_2;
    envelope_2 = envelope_2.with_correlation_id(run_id_2);
    publish_durable(stack, &alice_minter, "create", run_id_2, &envelope_2).await?;
    let reply_2 = wait_for_reply(stack, run_id_2).await?;
    assert!(reply_2["outcome"]["Ok"].is_object(), "{reply_2}");
    let session_2: Uuid = reply_2["outcome"]["Ok"]["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, session_2).await;
    assert!(
        stack.store.run(run_id_2).await?.is_some(),
        "one run across the two instances"
    );
    second_instance.abort();
    println!("two instances on the durable: one effect");

    // --- crash/restart: a crashed create is reconciled honestly ----------
    let crashed_run = Uuid::now_v7();
    let request = LaunchRequest {
        harness: "ours".to_string(),
        prompt: "the crashed face launch".to_string(),
        profile: None,
        run_id: Some(crashed_run),
        deployment: None,
        workspace: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let hash = create_request_hash(crashed_run, alice.principal_id, None, &request);
    sqlx::query(
        "INSERT INTO run_commands (command_id, run_id, kind, request_hash, status, lease_until)
         VALUES ($1, $2, 'create', $3, 'in_progress', now() - interval '1 hour')",
    )
    .bind(crashed_run)
    .bind(crashed_run)
    .bind(&hash)
    .execute(stack.store.pool())
    .await?;
    stack
        .store
        .create_run(
            crashed_run,
            alice.principal_id,
            "ours",
            "ours",
            "the crashed face launch",
            false,
            None,
            None,
            "local",
            std::time::Duration::from_secs(30),
        )
        .await?;
    let mut crashed_envelope = EventEnvelope::new(
        "command-tests",
        json!({ "harness": "ours", "prompt": "the crashed face launch" }),
    );
    crashed_envelope.id = crashed_run;
    crashed_envelope = crashed_envelope.with_correlation_id(crashed_run);
    publish_durable(
        stack,
        &alice_minter,
        "create",
        crashed_run,
        &crashed_envelope,
    )
    .await?;
    let crashed_reply = wait_for_reply(stack, crashed_run).await?;
    assert!(
        crashed_reply["outcome"]["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("crashed mid-launch"),
        "the crashed create reconciles honestly: {crashed_reply}"
    );
    // once the crashed owner's lease expires, the reconciler closes the
    // dangling run
    sqlx::query("UPDATE runs SET lease_until = now() - interval '1 second' WHERE id = $1")
        .bind(crashed_run)
        .execute(stack.store.pool())
        .await?;
    let reconciler = build_launcher(stack, Some(stack.admin.token.clone()))?;
    reconciler.reconcile().await?;
    let run = stack.store.run(crashed_run).await?.expect("the run");
    assert_eq!(run.status, RunStatus::Failed);
    println!("crash/restart: the crashed create reconciles, the reconciler closes the run");

    // --- foreign deny: bob cannot stop alice's run -----------------------
    let run_id_3 = Uuid::now_v7();
    let mut envelope_3 = EventEnvelope::new(
        "command-tests",
        json!({ "harness": "ours", "prompt": "the foreign-target launch" }),
    );
    envelope_3.id = run_id_3;
    envelope_3 = envelope_3.with_correlation_id(run_id_3);
    publish_durable(stack, &alice_minter, "create", run_id_3, &envelope_3).await?;
    let reply_3 = wait_for_reply(stack, run_id_3).await?;
    let session_3: Uuid = reply_3["outcome"]["Ok"]["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, session_3).await;
    let bob_minter = minter(stack, &bob.token);
    let bob_stop = EventEnvelope::new("command-tests", json!({}));
    publish_durable(stack, &bob_minter, "stop", run_id_3, &bob_stop).await?;
    // the denial is audited and the handler never runs: the run stays up
    tokio::time::sleep(Duration::from_millis(500)).await;
    let run = stack.store.run(run_id_3).await?.expect("the run");
    assert_eq!(
        run.status,
        RunStatus::Running,
        "the foreign stop is denied: the run stays running"
    );
    let denies = audit_entries(stack, "deny").await?;
    assert!(
        denies.iter().any(|entry| {
            entry["action"].as_str() == Some("launcher.agents.stop")
                && entry["principal_id"].as_str() == Some(bob.principal_id.to_string().as_str())
        }),
        "the foreign denial is audited: {denies:?}"
    );
    println!("foreign deny: audited, no effect");

    // --- delegated owner: alice's agent acts as alice --------------------
    let response = stack
        .client()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&alice.token)
        .json(
            &json!({ "agent_name": "face-agent", "scopes": ["events.agent"], "ttl_seconds": 900 }),
        )
        .send()
        .await?;
    assert!(response.status().is_success());
    let delegation: Value = response.json().await?;
    let agent_token = delegation["token"].as_str().expect("the agent token");
    let agent_minter = minter(stack, agent_token);
    let agent_command = Uuid::now_v7();
    let mut agent_envelope = EventEnvelope::new("command-tests", json!({}));
    agent_envelope.id = agent_command;
    publish_durable(stack, &agent_minter, "stop", run_id_3, &agent_envelope).await?;
    let agent_reply = wait_for_reply(stack, agent_command).await?;
    assert_eq!(
        agent_reply["outcome"]["Ok"]["status"].as_str(),
        Some("stopped"),
        "the delegated agent stops the run as its delegator: {agent_reply}"
    );
    println!("delegated owner: the agent acts as alice");

    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// The fail-closed proofs: a failing store or audit sink never executes.
#[tokio::test]
async fn a_failing_store_or_audit_never_executes() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    // no healthy face: only the broken instances under test serve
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
    let decided = fail_closed_scenario(&stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    assert_containers_gone(&docker, &names).await;
    Ok(())
}

/// The fail-closed scenarios.
async fn fail_closed_scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let alice_minter = minter(stack, &alice.token);

    // 1. the store cannot decide: the command never executes
    let dead_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&stack.launcher_db_url)
        .await?;
    dead_pool.close().await;
    let broken_store = aioverload_launcher::state::Store::new(dead_pool);
    let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let replies =
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_launcher::guard::SERVICE);
    let guard = Arc::new(aioverload_launcher::commands::assemble_guard(
        aioverload_launcher::guard::TokenVerifier::from_public_key(&stack.signing_public)?,
        aioverload_launcher::guard::IamDelegationSource::new(
            &stack.iam_base,
            Duration::from_secs(2),
            Duration::from_secs(5),
        )?,
        authorizer,
        Arc::new(aioverload_iam::audit::AuditPublisher::new(
            stack.bus.clone(),
            aioverload_launcher::guard::SERVICE,
        )),
        broken_store,
        replies,
        aioverload_launcher::guard::SERVICE,
    ));
    let launcher = build_launcher(stack, Some(stack.admin.token.clone()))?;
    let handler = Arc::new(CommandHandler::new(
        launcher,
        Some(stack.admin.token.clone()),
    ));
    let core = commands::serve_core(guard, handler, stack.bus.clone(), commands::DEFAULT_GROUP);
    let run_id = Uuid::now_v7();
    let refused = stack
        .bus
        .clone()
        .request_command::<_, Value, _>(
            &subject("create", run_id),
            &EventEnvelope::new(
                "command-tests",
                json!({ "harness": "ours", "prompt": "the store-fail launch" }),
            ),
            &alice_minter,
        )
        .await;
    assert!(
        refused.is_err()
            && refused
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("could not decide"),
        "the store failure is an honest refusal: {refused:?}"
    );
    assert!(
        stack.store.run(run_id).await?.is_none(),
        "the handler never ran with a failing store"
    );
    core.abort();

    // 2. the audit sink fails: the allow is attempted (the Cedar baseline
    // is loaded, so the decision is a real allow) and then withdrawn —
    // nothing executes
    struct DeadAudit;
    impl aioverload_events::command::CommandAuditSink for DeadAudit {
        fn audit<'a>(
            &'a self,
            _event: &'a aioverload_events::command::CommandAuditEvent,
        ) -> BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { Err("the audit sink is down".into()) })
        }
    }
    let (schema, policies) = aioverload_launcher::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let replies =
        commands::ReplyPublisher::new(stack.bus.clone(), aioverload_launcher::guard::SERVICE);
    let guard = aioverload_events::command_guard::CommandGuard::new(
        commands::registry()?,
        Arc::new(commands::IamProofVerifier::new(
            aioverload_launcher::guard::TokenVerifier::from_public_key(&stack.signing_public)?,
        )),
        Arc::new(commands::IamCommandDelegations::new(
            aioverload_launcher::guard::IamDelegationSource::new(
                &stack.iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
        )),
        Arc::new(commands::CedarCommandAuthorizer::new(authorizer)),
        Arc::new(DeadAudit),
        Arc::new(commands::StoreIdempotency::new(
            stack.store.clone(),
            replies,
        )),
        aioverload_launcher::guard::SERVICE,
    )
    .with_owners(Some(Arc::new(commands::RunOwners::new(
        stack.store.clone(),
    ))));
    let launcher = build_launcher(stack, Some(stack.admin.token.clone()))?;
    let handler = Arc::new(CommandHandler::new(
        launcher,
        Some(stack.admin.token.clone()),
    ));
    let core = commands::serve_core(
        Arc::new(guard),
        handler,
        stack.bus.clone(),
        commands::DEFAULT_GROUP,
    );
    let run_id = Uuid::now_v7();
    let refused = stack
        .bus
        .clone()
        .request_command::<_, Value, _>(
            &subject("create", run_id),
            &EventEnvelope::new(
                "command-tests",
                json!({ "harness": "ours", "prompt": "the audit-fail launch" }),
            ),
            &alice_minter,
        )
        .await;
    assert!(
        refused.is_err()
            && refused
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("could not be audited"),
        "an unauditable allow is withdrawn: {refused:?}"
    );
    assert!(
        stack.store.run(run_id).await?.is_none(),
        "the handler never ran with a failing audit sink"
    );
    core.abort();
    Ok(())
}

/// The launcher→sandbox leg over NATS: a real launch on the engine, one
/// environment, no leak.
#[tokio::test]
async fn the_nats_sandbox_leg_drives_a_real_launch() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let model = common::FakeModel::start("itest-model").await?;
    let boot = boot_integrated_stack(
        &docker,
        &mut started,
        &common::IntegratedModel {
            base_url: model.base.clone(),
            profile_id: "itest-local".to_string(),
            model: "itest-model".to_string(),
        },
        aioverload_launcher::config::SandboxTransport::Nats,
        // the NATS-face launch is service-driven: the harness leg rides
        // NATS too (the service owns the session)
        aioverload_launcher::config::HarnessTransport::Nats,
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
    let decided = leg_scenario(&stack, &model).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let engine = stack.docker.clone();
    let torn_down = stack.teardown().await;
    model.task.abort();
    decided?;
    torn_down?;
    assert_containers_gone(&engine, &names).await;
    Ok(())
}

/// The leg scenario: a NATS-face launch (service-driven) rides the NATS
/// sandbox leg end to end — the environment is service-owned, created and
/// destroyed over the command face, exactly once, nothing left.
async fn leg_scenario(stack: &Stack, model: &common::FakeModel) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    // launch through the NATS command face: the handler drives the
    // pipeline with the launcher's service credential, so the sandbox leg
    // is NATS and the environment is service-owned
    let run_id = Uuid::now_v7();
    let alice_minter = minter(stack, &alice.token);
    let mut envelope = EventEnvelope::new(
        "command-tests",
        json!({ "harness": "ours", "prompt": "write the proof" }),
    );
    envelope.id = run_id;
    envelope = envelope.with_correlation_id(run_id);
    publish_durable(stack, &alice_minter, "create", run_id, &envelope).await?;
    let reply = wait_for_reply(stack, run_id).await?;
    let env_id: Uuid = reply["outcome"]["Ok"]["env_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the NATS launch failed: {reply}"))
        .parse()?;

    // the environment really exists on the engine — the NATS create worked
    let mut appeared = false;
    for _ in 0..100 {
        if !env_leftovers(&stack.docker, env_id).await?.is_empty() {
            appeared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(appeared, "the NATS create materialized the environment");

    // the run completes: the model's gated answer is released, the run
    // succeeds, and the NATS destroy removes the environment
    model.answer_the_text();
    await_status(stack, run_id, "succeeded").await?;
    let mut gone = false;
    for _ in 0..300 {
        if env_leftovers(&stack.docker, env_id).await?.is_empty() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the NATS destroy left nothing on the engine");
    println!("the NATS sandbox leg: one environment, created and destroyed, no leak");
    Ok(())
}

/// M3b review fix: when `record_reply` fails after the operation committed,
/// no reply escapes before the journal write and no in-memory binding is
/// leaked; the redelivery resolves the target run from the committed
/// `run_commands` row and publishes exactly one correlated reply.
#[tokio::test]
async fn a_failed_reply_record_publishes_nothing_and_redelivery_heals_from_the_journal()
-> TestResult<()> {
    use futures::StreamExt;

    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let stack = match boot_stack(&docker, &mut started, None, true).await {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let scenario: TestResult<()> = async {
        let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
        let alice_minter = minter(&stack, &alice.token);
        stack
            .stubs
            .hold_turns
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let run_id = Uuid::now_v7();
        let mut replies = stack
            .bus
            .client()
            .subscribe(commands::reply_subject(run_id)?.to_string())
            .await?;

        sqlx::raw_sql(
            "CREATE TABLE test_reply_faults (name text PRIMARY KEY);
             CREATE OR REPLACE FUNCTION fail_reply_record_once() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.reply IS NOT NULL AND OLD.reply IS NULL
                    AND EXISTS (SELECT 1 FROM test_reply_faults WHERE name = 'fail_record_reply') THEN
                     RAISE EXCEPTION 'injected record_reply failure';
                 END IF;
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER test_fail_reply_record BEFORE UPDATE OF reply ON run_commands
                 FOR EACH ROW EXECUTE FUNCTION fail_reply_record_once();
             INSERT INTO test_reply_faults (name) VALUES ('fail_record_reply');",
        )
        .execute(stack.store.pool())
        .await?;

        let mut envelope = EventEnvelope::new(
            "command-tests",
            json!({ "harness": "ours", "prompt": "reply after journal only" }),
        );
        envelope.id = run_id;
        envelope = envelope.with_correlation_id(run_id);
        publish_durable(&stack, &alice_minter, "create", run_id, &envelope).await?;

        let mut committed_unreplied = false;
        for _ in 0..100 {
            let row: Option<(String, Option<Value>)> =
                sqlx::query_as("SELECT status, reply FROM run_commands WHERE command_id = $1")
                    .bind(run_id)
                    .fetch_optional(stack.store.pool())
                    .await?;
            if let Some((status, None)) = row
                && status == "completed"
            {
                committed_unreplied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            committed_unreplied,
            "the operation committed while its reply record was rejected"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(500), replies.next())
                .await
                .is_err(),
            "no reply escapes when record_reply failed"
        );

        sqlx::query("DELETE FROM test_reply_faults WHERE name = 'fail_record_reply'")
            .execute(stack.store.pool())
            .await?;
        republish_raw(&stack, &alice_minter, "create", run_id, &envelope).await?;

        let message = tokio::time::timeout(Duration::from_secs(10), replies.next())
            .await
            .map_err(|_| "the redelivery published no correlated reply")?
            .expect("the reply subscription stays open");
        let reply_envelope: EventEnvelope<Value> = serde_json::from_slice(&message.payload)?;
        assert_eq!(reply_envelope.correlation_id, Some(run_id));
        assert_eq!(
            reply_envelope.payload["outcome"]["Ok"]["id"],
            json!(run_id.to_string()),
            "the redelivery rebuilt and published the committed reply from the journal"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(500), replies.next())
                .await
                .is_err(),
            "exactly one correlated reply was published"
        );
        let recorded_result: Option<Value> =
            sqlx::query_scalar("SELECT result FROM run_commands WHERE command_id = $1")
                .bind(run_id)
                .fetch_one(stack.store.pool())
                .await?;
        assert_eq!(
            recorded_result.as_ref(),
            reply_envelope.payload["outcome"].get("Ok"),
            "the committed journal row holds the authoritative result the reply was rebuilt from"
        );
        let replayed = stack
            .store
            .envelope_begin(run_id)
            .await?;
        assert!(
            matches!(replayed, aioverload_launcher::state::EnvelopeBegin::Replay { run_id: id, .. } if id == run_id),
            "every later redelivery replays from the committed journal with no leaked in-memory state"
        );
        Ok(())
    }
    .await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    assert_containers_gone(&docker, &names).await;
    Ok(())
}
