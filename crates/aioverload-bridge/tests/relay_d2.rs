//! The D2 relay against the real bus and the real iam (ADR-0019 §1, §4):
//! the bridge relays to the harness session face, reusing the caller's
//! command id as the harness envelope id, with per-command proofs from the
//! deployment credential.
//!
//! The harness face is a test double honoring the committed harness
//! command contract (`harness.v0.session.<sid>.cmd.*`, replies on
//! `...evt.reply` with the turn events in the reply value) — the real
//! harness daemon joins in the acceptance lane. What is proven here, for
//! real, against the published iam (d4c1baf):
//!
//! - the production credential mechanics: the deployment principal's API
//!   key exchanges through iam's real `POST /v0/tokens/exchange` with the
//!   `delegation_id` of the chained exchange — the issued token carries
//!   the real `on_behalf_of` chain (the owner, the delegation record) and
//!   the delegation's fresh scopes — and every relayed command carries a
//!   proof minted by iam's real `POST /v0/command-proofs`, bound to the
//!   exact harness subject and carrying the same chain;
//! - the renewal at half-life against the real iam: a short-lived token
//!   rotates, and the renewed token's proofs still carry the chain;
//! - the same command id rides the harness envelope, so the harness
//!   journal is the authoritative dedup (ADR-0019 §3);
//! - the correlated reply drives the bridge's reply, and the turn events
//!   are republished as the deployment's `evt.output`, causally chained;
//! - the bounded wait fails honestly when the harness face is silent.

mod common;

use std::sync::Arc;
use std::time::Duration;

use aioverload_bridge::credentials::{IamClient, TokenManager};
use aioverload_bridge::face::BridgeEvents;
use aioverload_bridge::relay::HarnessRelay;
use aioverload_events::command::{PROOF_HEADER, payload_hash};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use common::*;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// The harness command subject of one session.
fn harness_subject(session_id: Uuid, verb: &str) -> Subject {
    aioverload_events::command::command_subject(
        "harness",
        Version::V0,
        "session",
        session_id.to_string(),
        verb,
    )
    .expect("the harness command subject builds")
}

/// One command the fake harness received.
struct ReceivedCommand {
    /// The envelope id — must be the bridge's command id.
    envelope_id: Uuid,
    /// The verified proof claims.
    claims: aioverload_iam::token::TokenClaims,
    /// The payload.
    payload: Value,
}

/// The fake harness face: consumes the session's command stream, verifies
/// every proof with iam's real public key, records the commands, and
/// answers on the correlated reply channel with a turn-shaped reply.
struct FakeHarness {
    /// The recorded commands.
    received: std::sync::Arc<std::sync::Mutex<Vec<ReceivedCommand>>>,
    /// The serving task.
    task: tokio::task::JoinHandle<()>,
}

impl FakeHarness {
    /// Boots the fake face for one session: the command stream (so the
    /// durable publish lands) and a core subscription reading the
    /// commands — the proof header rides the message either way.
    async fn boot(bus: &EventBus, iam: &Iam, session_id: Uuid, run: &str) -> TestResult<Self> {
        let stream_name = format!("HARNESS_CMD_{run}");
        let filter = SubjectFilter::new(format!("harness.v0.session.{session_id}.cmd.>"))?;
        bus.jetstream()
            .get_or_create_stream(
                &aioverload_events::stream::StreamSpec::new(stream_name, vec![filter])
                    .with_retention(aioverload_events::stream::Retention::WorkQueue),
            )
            .await?;
        let verifier = aioverload_iam::token::TokenVerifier::from_public_key(&iam.signing_public)?;
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = received.clone();
        let bus = bus.clone();
        let mut commands = bus
            .client()
            .subscribe(format!("harness.v0.session.{session_id}.cmd.>"))
            .await?;
        let task = tokio::spawn(async move {
            while let Some(message) = commands.next().await {
                let proof = message
                    .headers
                    .as_ref()
                    .and_then(|headers| headers.get(PROOF_HEADER))
                    .map(|proof| proof.to_string());
                let outcome =
                    (|| -> SharedResult<(Uuid, aioverload_iam::token::TokenClaims, Value)> {
                        let proof = proof.ok_or("the command carries no proof")?;
                        let claims = verifier.verify(&proof)?;
                        let envelope: EventEnvelope<Value> =
                            serde_json::from_slice(&message.payload)
                                .map_err(|e| format!("the envelope does not parse: {e}"))?;
                        if claims.audience.as_deref() != Some(message.subject.as_str()) {
                            return Err("the proof names another audience".into());
                        }
                        if claims.payload_hash.as_deref()
                            != Some(payload_hash(&message.payload).as_str())
                        {
                            return Err("the proof does not cover the payload".into());
                        }
                        Ok((envelope.id, claims, envelope.payload))
                    })();
                let reply_subject = Subject::new(
                    "harness",
                    Version::V0,
                    format!("session.{session_id}.evt.reply"),
                )
                .expect("the reply subject builds");
                let (command_id, reply) = match outcome {
                    Ok((command_id, claims, payload)) => {
                        recorded
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push(ReceivedCommand {
                                envelope_id: command_id,
                                claims,
                                payload,
                            });
                        let value = if message.subject.ends_with(".cmd.stop") {
                            json!({ "stopped": true })
                        } else {
                            json!({
                                "turn_id": Uuid::now_v7(),
                                "outcome": "completed",
                                "events": [
                                    { "kind": "agent_message", "session_id": session_id, "text": "fake harness answer" },
                                ],
                            })
                        };
                        (
                            command_id,
                            json!({ "command_id": command_id, "outcome": { "Ok": value } }),
                        )
                    }
                    Err(reason) => (
                        Uuid::nil(),
                        json!({ "command_id": Uuid::nil(), "outcome": { "Err": reason.to_string() } }),
                    ),
                };
                let envelope =
                    EventEnvelope::new("fake-harness", reply).with_correlation_id(command_id);
                let _ = bus.publish(&reply_subject, &envelope).await;
            }
        });
        Ok(FakeHarness { received, task })
    }

    /// The recorded commands, in arrival order.
    fn commands(&self) -> Vec<(Uuid, Value)> {
        self.received
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|command| (command.envelope_id, command.payload.clone()))
            .collect()
    }

    /// The claims of the first recorded command.
    fn first_claims(&self) -> aioverload_iam::token::TokenClaims {
        self.received
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first()
            .expect("a command was recorded")
            .claims
            .clone()
    }
}

impl Drop for FakeHarness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The D2 stack: containers, iam, the owner, the delegation, the API key.
struct D2Stack {
    /// The cleanup guard.
    _cleanup: Cleanup,
    /// The bus.
    bus: EventBus,
    /// The iam stack.
    iam: Iam,
    /// The owner.
    owner: Token,
    /// The delegation X→D.
    delegation: Delegation,
    /// The deployment principal's API key.
    api_key: String,
    /// The deployment id.
    deployment_id: Uuid,
    /// The harness session id.
    session_id: Uuid,
}

/// Boots the D2 stack: the owner, the `X→D` delegation (the self-resource
/// route), and the deployment principal's API key (the admin route) — the
/// slice's issuance chain with the existing iam routes only.
async fn boot_d2(run: &str) -> TestResult<D2Stack> {
    boot_d2_with_token_ttl(run, 900).await
}

/// The same stack with a custom iam token ttl — the renewal proof uses a
/// short one so the half-life renewal is observable in seconds.
async fn boot_d2_with_token_ttl(run: &str, token_ttl_seconds: u64) -> TestResult<D2Stack> {
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());
    let postgres = start_container(
        &docker,
        &format!("bridge-d2-pg-{run}"),
        POSTGRES_IMAGE,
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    cleanup.track(&postgres.name);
    let nats = start_nats(&docker, &format!("bridge-d2-nats-{run}")).await?;
    cleanup.track(&nats.name);
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);
    let iam =
        boot_iam_with_token_ttl(&nats_url, None, &postgres.port, run, token_ttl_seconds).await?;
    let bus = EventBus::connect(nats_url.as_str()).await?;
    // the owner holds two seeded scopes, so the delegation can be a
    // strictly smaller subset (the harness owner gate checks the chain,
    // not the scope values)
    let owner = create_principal(
        &iam,
        "owner",
        "owner-pass",
        &["events.session", "events.agent"],
    )
    .await?;
    let delegation = create_delegation(
        &iam,
        "owner",
        "owner-pass",
        "deployment-agent",
        &["events.session"],
    )
    .await?;
    let api_key = create_api_key(&iam, delegation.agent_id, "deployment-key").await?;
    Ok(D2Stack {
        _cleanup: cleanup,
        bus,
        iam,
        owner,
        delegation,
        api_key,
        deployment_id: Uuid::now_v7(),
        session_id: Uuid::now_v7(),
    })
}

/// The production credential mechanics and the relay contract: the API
/// key exchanges, every relayed command carries the same command id and a
/// bound proof, the reply drives the bridge, the turn events republish.
#[tokio::test]
async fn the_d2_relay_uses_the_same_command_id_with_bound_proofs() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d2(&run).await?;
    let harness = FakeHarness::boot(&stack.bus, &stack.iam, stack.session_id, &run).await?;

    // the production credential: the API key exchanges through the real iam
    let client = IamClient::new(
        &stack.iam.base,
        Duration::from_millis(2000),
        Duration::from_millis(5000),
    )?;
    let manager = TokenManager::boot(
        client.clone(),
        aioverload_bridge::config::Secret::new(&stack.api_key),
        stack.delegation.delegation_id,
    )
    .await?;

    // the chained exchange is live (iam d4c1baf): the exchanged token
    // carries the real chain — the owner as the on-behalf-of actor, the
    // delegation record, and the delegation's fresh scopes
    let exchanged = client
        .exchange(&stack.api_key, Some(stack.delegation.delegation_id))
        .await?;
    let verifier =
        aioverload_iam::token::TokenVerifier::from_public_key(&stack.iam.signing_public)?;
    let claims = verifier.verify(&exchanged.token)?;
    assert_eq!(claims.subject, stack.delegation.agent_id);
    let actor = claims
        .on_behalf_of
        .expect("the chained exchange carries the on-behalf-of chain");
    assert_eq!(actor.id, stack.owner.principal_id, "the on-behalf-of owner");
    assert_eq!(
        actor.delegation_id,
        Some(stack.delegation.delegation_id),
        "the delegation record the harness guard introspects"
    );
    assert_eq!(
        claims.scopes, stack.delegation.scopes,
        "the delegation's fresh scopes ride the exchanged token"
    );

    // the relay, over the production credential
    let events = BridgeEvents::new(stack.bus.clone(), stack.deployment_id, "bridge-service");
    let relay = HarnessRelay::new(
        stack.session_id,
        stack.bus.clone(),
        manager,
        events,
        Duration::from_millis(3000),
    );
    let mut outputs = subscribe_outputs(&stack.bus, stack.deployment_id).await?;
    let command_id = Uuid::now_v7();
    let value = relay.message(command_id, "hello harness".to_string()).await;
    let value = value.expect("the relay succeeds");
    assert_eq!(value["outcome"], json!("completed"));

    // the harness saw the caller's command id as the envelope id, with a
    // proof bound to the exact harness subject
    let commands = harness.commands();
    assert_eq!(commands.len(), 1, "one command reached the harness");
    assert_eq!(
        commands[0].0, command_id,
        "the harness envelope id IS the caller's command id"
    );
    assert_eq!(commands[0].1["content"], json!("hello harness"));
    let claims = harness.first_claims();
    assert_eq!(
        claims.audience.as_deref(),
        Some(
            harness_subject(stack.session_id, "message")
                .to_string()
                .as_str()
        ),
        "the proof is bound to the exact harness subject"
    );
    assert_eq!(claims.subject, stack.delegation.agent_id);
    // the proof the harness face verified carries the chain too — minted
    // from the chained token, exactly what the harness owner gate needs
    let actor = claims
        .on_behalf_of
        .expect("the relayed proof carries the chain");
    assert_eq!(actor.id, stack.owner.principal_id);
    assert_eq!(actor.delegation_id, Some(stack.delegation.delegation_id));
    assert_eq!(claims.scopes, stack.delegation.scopes);

    // the turn events were republished as the deployment's outputs,
    // causally chained to the command
    let received = tokio::time::timeout(Duration::from_secs(5), outputs.next())
        .await?
        .expect("an output event")?;
    assert_eq!(received.correlation_id, Some(command_id));
    assert_eq!(received.causation_id, Some(command_id));
    assert_eq!(received.payload["text"], json!("fake harness answer"));

    // a stop relays the same way
    let stop_id = Uuid::now_v7();
    let stopped = relay.stop(stop_id).await;
    assert_eq!(stopped.expect("the stop succeeds")["stopped"], json!(true));
    let commands = harness.commands();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[1].0, stop_id);
    Ok(())
}

/// The bounded wait fails honestly when the harness face is silent.
#[tokio::test]
async fn a_silent_harness_fails_the_bounded_wait() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d2(&run).await?;
    // the command stream exists (the platform face), nobody answers
    let filter = SubjectFilter::new(format!("harness.v0.session.{}.cmd.>", stack.session_id))?;
    stack
        .bus
        .jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(format!("HARNESS_CMD_{run}"), vec![filter])
                .with_retention(aioverload_events::stream::Retention::WorkQueue),
        )
        .await?;
    let client = IamClient::new(
        &stack.iam.base,
        Duration::from_millis(2000),
        Duration::from_millis(5000),
    )?;
    let manager = TokenManager::boot(
        client,
        aioverload_bridge::config::Secret::new(&stack.api_key),
        stack.delegation.delegation_id,
    )
    .await?;
    let events = BridgeEvents::new(stack.bus.clone(), stack.deployment_id, "bridge-service");
    let relay = HarnessRelay::new(
        stack.session_id,
        stack.bus.clone(),
        manager,
        events,
        Duration::from_millis(800),
    );
    let outcome = relay.message(Uuid::now_v7(), "anyone?".to_string()).await;
    let error = outcome.expect_err("a silent harness fails honestly");
    assert!(
        error.contains("did not answer"),
        "the failure names the bounded wait: {error}"
    );
    Ok(())
}

/// The chained-token compatibility: a proof minted from the existing
/// `POST /v0/delegations` agent token carries the on-behalf-of chain the
/// harness owner gate needs — the real-time compatible path while the iam
/// lane's chained exchange is unpublished.
#[tokio::test]
async fn the_delegation_token_carries_the_chain_the_owner_gate_needs() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d2(&run).await?;
    let harness = FakeHarness::boot(&stack.bus, &stack.iam, stack.session_id, &run).await?;

    // the relay over the delegation token (the compatible real-time path):
    // the proof mints through the real iam with the agent's chained token
    let minter: Arc<dyn aioverload_events::command::ProofMinter> =
        Arc::new(IamMinter::new(&stack.iam.base, &stack.delegation.token));
    let events = BridgeEvents::new(stack.bus.clone(), stack.deployment_id, "bridge-service");
    let relay = HarnessRelay::new(
        stack.session_id,
        stack.bus.clone(),
        minter,
        events,
        Duration::from_millis(3000),
    );
    let command_id = Uuid::now_v7();
    let value = relay.message(command_id, "chained hello".to_string()).await;
    value.expect("the relay succeeds over the chained token");

    // the proof the harness face verified carries the chain: the agent as
    // the subject, the owner as the on-behalf-of actor, the delegation id
    let claims = harness.first_claims();
    assert_eq!(claims.subject, stack.delegation.agent_id);
    let actor = claims
        .on_behalf_of
        .expect("the delegation token's proof carries the chain");
    assert_eq!(actor.id, stack.owner.principal_id, "the on-behalf-of owner");
    assert_eq!(
        actor.delegation_id,
        Some(stack.delegation.delegation_id),
        "the delegation record the harness guard introspects"
    );
    assert_eq!(
        claims.scopes, stack.delegation.scopes,
        "the delegation's fresh scopes ride the proof"
    );
    Ok(())
}

/// The renewal against the real iam (d4c1baf): with a two-second token,
/// the manager re-exchanges at half-life, the token rotates, and the
/// renewed token still carries the chain — the relay keeps working across
/// the renewal.
#[tokio::test]
async fn the_token_renews_at_half_life_against_the_real_iam() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d2_with_token_ttl(&run, 2).await?;
    let harness = FakeHarness::boot(&stack.bus, &stack.iam, stack.session_id, &run).await?;
    let client = IamClient::new(
        &stack.iam.base,
        Duration::from_millis(2000),
        Duration::from_millis(5000),
    )?;
    let manager = TokenManager::boot(
        client,
        aioverload_bridge::config::Secret::new(&stack.api_key),
        stack.delegation.delegation_id,
    )
    .await?;
    let first_expiry = manager.expires_at();
    let renewal = manager.spawn_renewal();

    // the half-life renewal re-exchanges against the real iam
    wait_for("the half-life renewal", Duration::from_secs(6), || {
        manager.expires_at() > first_expiry
    })
    .await?;

    // the renewed token still carries the chain: a relayed command's proof
    // verifies with the on-behalf-of owner and the delegation's scopes
    let events = BridgeEvents::new(stack.bus.clone(), stack.deployment_id, "bridge-service");
    let relay = HarnessRelay::new(
        stack.session_id,
        stack.bus.clone(),
        manager,
        events,
        Duration::from_millis(3000),
    );
    let command_id = Uuid::now_v7();
    relay
        .message(command_id, "after renewal".to_string())
        .await
        .expect("the relay succeeds after the renewal");
    let claims = harness.first_claims();
    let actor = claims
        .on_behalf_of
        .expect("the renewed token's proof carries the chain");
    assert_eq!(actor.id, stack.owner.principal_id);
    assert_eq!(actor.delegation_id, Some(stack.delegation.delegation_id));
    assert_eq!(claims.scopes, stack.delegation.scopes);
    renewal.abort();
    Ok(())
}
