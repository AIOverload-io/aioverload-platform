//! Operator-mode credentials spike (SP1–SP3) over a real `nats:2.12.4` server
//! in testcontainers, running with a trusted operator and a full account
//! resolver — the deployment shape ADR-0017's per-deployment credentials need.
//!
//! SP1 proves the server semantics the credential ADR will lean on:
//! - a user JWT signed by an account signing key (iam's `mint_user` shape)
//!   authenticates and its exact allow lists are server-enforced;
//! - the legacy self-signed account-type JWT (`nats_creds::mint`) is rejected
//!   at CONNECT, and with an operator configured a static user/password or an
//!   anonymous client is rejected too (the flag-day proof);
//! - a live connection is closed by the server at the user JWT `exp`, and a
//!   reconnect with the expired JWT is refused;
//! - `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE` with `revocations` closes the live
//!   connection quickly and refuses the revoked JWT, and rebuilding the
//!   account JWT without the entry after the old JWT's expiry is safe;
//! - removing the account signing key evicts the live client it signed.
//!
//! SP2 proves the client mechanics with async-nats 0.50: an `with_auth_callback`
//! client whose callback returns the current in-memory JWT recovers on its own
//! after a drop at expiry once the callback starts returning a fresh JWT — no
//! client rebuild, no file — while a credentials-file client never recovers
//! because the file is read once at options build; and a publish against a
//! stopped server surfaces at the flushed write barrier, never as a silent
//! wait.
//!
//! SP3 proves the production-shaped seam end to end: the accepted user-JWT
//! shape plus the bus's `BusOptions::with_auth_credential`, including the
//! fail-fast refusal semantics of the bounded initial-connect retry. The user
//! JWTs come from a test-local mint mirroring iam's accepted `mint_user`
//! shape (ADR-0021); the production mint itself is proven against this same
//! server shape by iam's own integration suite, so this crate stays
//! publishable independently of the iam release order.
//!
//! No seed or JWT ever appears in an assertion message, a log or a `Debug`.

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use chrono::Utc;
use futures::{Stream, StreamExt};
use nkeys::KeyPair;
use serde_json::json;
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::Nats;
use uuid::Uuid;

use aioverload_events::bus::{AuthCredential, BusOptions, EventBus, Received};
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle::EnvCreated;
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_shared::SharedResult;
use async_nats as nats;

/// Everything a spike test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a message or a state change before giving up.
const WAIT_TIMEOUT: Duration = Duration::from_secs(25);

/// The short user-JWT lifetime for the expiry proofs: long enough to connect
/// and exchange a message, short enough to keep the tests fast.
const SHORT_TTL: Duration = Duration::from_secs(5);

/// A comfortable lifetime for credentials that must outlive a whole test.
const LONG_TTL: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------
// JWT helpers: the operator and account material is ops artifacts (in
// production: platform provisioning), so the tests build it directly. User
// JWTs come from the test-local `mint_user_jwt`, which mirrors iam's accepted
// `mint_user` shape exactly (ADR-0021, findings F1/F2) — the production mint
// is proven end-to-end against this same server shape in iam's own suite,
// and keeping this file iam-free lets the events crate publish independently.
// ---------------------------------------------------------------------------

/// The subject allow lists of one test user.
#[derive(Debug, Clone, Default)]
struct Scope {
    publish: Vec<String>,
    subscribe: Vec<String>,
}

impl Scope {
    fn empty() -> Self {
        Scope::default()
    }

    fn publishing(mut self, subject: &str) -> Self {
        self.publish.push(subject.to_string());
        self
    }

    fn subscribing(mut self, subject: &str) -> Self {
        self.subscribe.push(subject.to_string());
        self
    }
}

/// A minted test user: the stable identity, the seed and the JWT.
struct TestUser {
    user_public_key: String,
    user_seed: String,
    user_jwt: String,
    expires_at: chrono::DateTime<Utc>,
}

/// Mints a user JWT in iam's accepted operator-mode shape: `type: user`,
/// `iss` the account signing key, `nats.issuer_account` the account, the
/// exact allow lists and the explicit flat limits (F2). `user_seed` keeps
/// the identity stable across renewals.
fn mint_user_jwt(
    _principal_id: Uuid,
    account_public_key: &str,
    signing_seed: &str,
    user_seed: Option<&str>,
    scope: &Scope,
    ttl: Duration,
) -> TestResult<TestUser> {
    let signing_key = KeyPair::from_seed(signing_seed)?;
    let user = match user_seed {
        Some(seed) => KeyPair::from_seed(seed)?,
        None => KeyPair::new_user(),
    };
    let now = Utc::now();
    let expires_at = now + chrono::Duration::from_std(ttl)?;
    let claims = json!({
        "sub": user.public_key(),
        "iss": signing_key.public_key(),
        "iat": now.timestamp(),
        "exp": expires_at.timestamp(),
        "jti": Uuid::now_v7().to_string(),
        "nats": {
            "type": "user",
            "issuer_account": account_public_key,
            "pub": { "allow": scope.publish, "deny": [] },
            "sub": { "allow": scope.subscribe, "deny": [] },
            "subs": -1, "data": -1, "payload": -1,
            "version": 2,
        },
    });
    Ok(TestUser {
        user_public_key: user.public_key(),
        user_seed: user.seed()?,
        user_jwt: sign_jwt(claims, &signing_key)?,
        expires_at,
    })
}

/// The legacy self-signed account shape (`nats_creds::mint`): rejected at
/// CONNECT by an operator-mode server — the rejection control.
struct LegacyCredentials {
    account_seed: String,
    account_jwt: String,
}

fn legacy_mint(scope: &Scope, ttl: Duration) -> TestResult<LegacyCredentials> {
    let account = KeyPair::new_account();
    let now = Utc::now();
    let claims = json!({
        "sub": account.public_key(),
        "iss": account.public_key(),
        "iat": now.timestamp(),
        "exp": (now + chrono::Duration::from_std(ttl)?).timestamp(),
        "jti": Uuid::now_v7().to_string(),
        "nats": {
            "type": "account",
            "pub": { "allow": scope.publish, "deny": [] },
            "sub": { "allow": scope.subscribe, "deny": [] },
            "limits": { "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1, "wildcards": true },
            "version": 2,
        },
    });
    Ok(LegacyCredentials {
        account_seed: account.seed()?,
        account_jwt: sign_jwt(claims, &account)?,
    })
}

/// Encodes one JWT segment.
fn jwt_segment(value: &serde_json::Value) -> String {
    BASE64URL.encode(value.to_string().as_bytes())
}

/// Signs a JWT with the given nkey.
fn sign_jwt(claims: serde_json::Value, signer: &KeyPair) -> TestResult<String> {
    let header = json!({ "typ": "JWT", "alg": "ed25519-nkey" });
    let signing_input = format!("{}.{}", jwt_segment(&header), jwt_segment(&claims));
    let signature = signer.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", BASE64URL.encode(signature)))
}

/// The operator JWT: self-signed, no expiry (the platform root of trust).
fn operator_jwt(operator: &KeyPair) -> TestResult<String> {
    sign_jwt(
        json!({
            "sub": operator.public_key(),
            "iss": operator.public_key(),
            "iat": Utc::now().timestamp(),
            "jti": Uuid::now_v7().to_string(),
            "nats": { "type": "operator", "version": 2 },
        }),
        operator,
    )
}

/// An account JWT signed by the operator, optionally carrying account signing
/// keys and a revocation list (`{ user_pub: unix_timestamp }`).
fn account_jwt(
    account_public_key: &str,
    operator: &KeyPair,
    signing_keys: &[String],
    revocations: Option<serde_json::Value>,
) -> TestResult<String> {
    let now = Utc::now().timestamp();
    let mut nats_claims = json!({
        "type": "account",
        "version": 2,
        // Explicit unlimited limits, as nsc renders them: an absent `limits`
        // object decodes with `conn: 0`, which the server enforces as "no
        // active connections allowed".
        "limits": {
            "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1,
            "wildcards": true, "conn": -1, "leaf": -1,
        },
    });
    if !signing_keys.is_empty() {
        nats_claims["signing_keys"] = json!(signing_keys);
    }
    if let Some(revocations) = revocations {
        nats_claims["revocations"] = revocations;
    }
    sign_jwt(
        json!({
            "sub": account_public_key,
            "iss": operator.public_key(),
            "iat": now,
            "exp": now + 3600,
            "jti": Uuid::now_v7().to_string(),
            "nats": nats_claims,
        }),
        operator,
    )
}

// ---------------------------------------------------------------------------
// The server fixture: nats:2.12.4, operator mode, full resolver, SYS seeded.
// ---------------------------------------------------------------------------

/// A running operator-mode NATS server with its provisioning material.
struct OperatorNats {
    _container: ContainerAsync<Nats>,
    url: String,
    operator: KeyPair,
    sys_account: KeyPair,
}

impl OperatorNats {
    /// Boots the server: operator configured, full resolver on a container
    /// directory, only the SYS account pre-seeded (every other account is
    /// created through `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE`, as production
    /// provisioning would).
    async fn start() -> TestResult<Self> {
        let operator = KeyPair::new_operator();
        let operator_jwt = operator_jwt(&operator)?;
        let sys_account = KeyPair::new_account();
        let sys_jwt = account_jwt(&sys_account.public_key(), &operator, &[], None)?;
        let config = format!(
            "port: 4222\n\
             operator: \"{operator_jwt}\"\n\
             system_account: \"{sys}\"\n\
             resolver: {{\n  type: full\n  dir: /tmp/nats-resolver\n}}\n",
            sys = sys_account.public_key(),
        );
        let container = Nats::default()
            .with_tag("2.12.4")
            .with_copy_to(
                format!("/tmp/nats-resolver/{}.jwt", sys_account.public_key()),
                sys_jwt.into_bytes(),
            )
            .with_copy_to("/etc/nats/operator-spike.conf", config.into_bytes())
            .with_cmd(["-c", "/etc/nats/operator-spike.conf"])
            .start()
            .await?;
        let port = container.get_host_port_ipv4(4222).await?;
        Ok(OperatorNats {
            _container: container,
            url: format!("nats://127.0.0.1:{port}"),
            operator,
            sys_account,
        })
    }

    /// Connects a system-account user (publish/subscribe on `>`), the identity
    /// production provisioning would use to push account JWTs.
    async fn sys_client(&self) -> TestResult<nats::Client> {
        let credentials = mint_user_jwt(
            Uuid::now_v7(),
            &self.sys_account.public_key(),
            &self.sys_account.seed()?,
            None,
            &Scope::empty().publishing(">").subscribing(">"),
            LONG_TTL,
        )?;
        connect_user(&self.url, &credentials).await
    }

    /// Pushes an account JWT through `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE`,
    /// creating or replacing the account in the resolver.
    async fn push_account(
        &self,
        sys: &nats::Client,
        account: &KeyPair,
        signing_keys: &[String],
        revocations: Option<serde_json::Value>,
    ) -> TestResult {
        let jwt = account_jwt(
            &account.public_key(),
            &self.operator,
            signing_keys,
            revocations,
        )?;
        let reply = sys
            .request(
                format!("$SYS.REQ.ACCOUNT.{}.CLAIMS.UPDATE", account.public_key()),
                jwt.into(),
            )
            .await?;
        let body = String::from_utf8(reply.payload.to_vec())?;
        if body.contains("\"error\"") {
            return Err(format!("the server refused the account claims: {body}").into());
        }
        Ok(())
    }

    /// Mints an application account (account key plus one signing key) and
    /// provisions it on the server.
    async fn provision_account(&self, sys: &nats::Client) -> TestResult<(KeyPair, KeyPair)> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        self.push_account(sys, &account, &[signing_key.public_key()], None)
            .await?;
        Ok((account, signing_key))
    }

    /// Stops the server container at once (SIGKILL) — the fast-fail
    /// proof's dead server: a publish against it must surface at the
    /// flush, not as a silent wait.
    async fn stop(&self) -> TestResult<()> {
        self._container.stop_with_timeout(Some(0)).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Client helpers.
// ---------------------------------------------------------------------------

/// Connect options presenting a user JWT and signing the server nonce with the
/// user seed — the plain async-nats JWT path, independent of the events bus.
fn jwt_options(credentials: &TestUser) -> nats::ConnectOptions {
    let seed = credentials.user_seed.clone();
    nats::ConnectOptions::new().jwt(credentials.user_jwt.clone(), move |nonce| {
        let seed = seed.clone();
        async move {
            let key_pair = KeyPair::from_seed(&seed).map_err(nats::AuthError::new)?;
            key_pair.sign(&nonce).map_err(nats::AuthError::new)
        }
    })
}

/// Connects a user with its JWT credentials.
async fn connect_user(url: &str, credentials: &TestUser) -> TestResult<nats::Client> {
    Ok(jwt_options(credentials).connect(url).await?)
}

/// Connects and requires a refusal; returns the error for kind/message
/// assertions. The diagnostics line never carries a seed or a JWT.
async fn expect_refusal(
    url: &str,
    options: nats::ConnectOptions,
    what: &str,
) -> TestResult<nats::ConnectError> {
    let error = options.connect(url).await.expect_err(what);
    eprintln!("{what}: kind={:?} message={error}", error.kind());
    Ok(error)
}

/// Asserts the refusal is an authentication/authorization one — the
/// deterministic class the bus never retries.
fn assert_auth_refusal(error: &nats::ConnectError, what: &str) {
    assert!(
        matches!(
            error.kind(),
            nats::ConnectErrorKind::AuthorizationViolation | nats::ConnectErrorKind::Authentication
        ),
        "{what}: expected an authentication/authorization refusal, got {:?}: {error}",
        error.kind(),
    );
}

/// Records every client event for later assertions, with the elapsed time of
/// each arrival printed for `--nocapture` diagnosis.
#[derive(Clone)]
struct EventLog {
    events: Arc<Mutex<Vec<nats::Event>>>,
    started: Instant,
}

impl Default for EventLog {
    fn default() -> Self {
        EventLog {
            events: Arc::new(Mutex::new(Vec::new())),
            started: Instant::now(),
        }
    }
}

impl EventLog {
    /// The `event_callback` argument feeding this log.
    fn callback(&self) -> impl Fn(nats::Event) -> std::future::Ready<()> + Send + Sync + 'static {
        let log = self.clone();
        move |event| {
            eprintln!("client event at {:>7.3?}: {event}", log.started.elapsed());
            log.events.lock().expect("event log mutex").push(event);
            std::future::ready(())
        }
    }

    fn count(&self, predicate: impl Fn(&nats::Event) -> bool) -> usize {
        self.events
            .lock()
            .expect("event log mutex")
            .iter()
            .filter(|event| predicate(event))
            .count()
    }

    fn connected(&self) -> usize {
        self.count(|event| matches!(event, nats::Event::Connected))
    }

    fn disconnected(&self) -> usize {
        self.count(|event| matches!(event, nats::Event::Disconnected))
    }

    fn describe(&self) -> String {
        format!("{:?}", self.events.lock().expect("event log mutex"))
    }
}

/// Renders the clients' recorded connection events for a failure
/// message — the diagnosis a bare `Elapsed(())` timeout cannot give (the
/// CI-incident follow-up: a never-arriving publish surfaces the clients'
/// connection history, not just the 25 s bound).
fn describe_events(logs: &[(&str, &EventLog)]) -> String {
    logs.iter()
        .map(|(name, log)| format!("{name} client events: {}", log.describe()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Flushes the publishing client after a publish under test, bounded by
/// [`WAIT_TIMEOUT`] — the CI-incident hardening. async-nats 0.50's
/// `publish` is fire-and-forget: the message lands in the client's write
/// buffer, so a dead socket would otherwise surface only as the silent
/// bounded wait at the delivery assertion. `flush` drains that write
/// buffer to the socket — a client-side write barrier, verified against
/// the async-nats source: it is not a PING/PONG roundtrip and it neither
/// consumes nor reorders the monitors' deliveries, so it cannot mask the
/// allow-list assertions (for a forbidden publish it makes the negative
/// window STRICTER: the message provably reached the server). The bound
/// keeps the failure inside the test budget: flush otherwise waits for a
/// reconnect, and async-nats' default reconnect budget is unbounded.
async fn flush_publisher(
    client: &nats::Client,
    what: &str,
    logs: &[(&str, &EventLog)],
) -> TestResult {
    let error: Box<dyn std::error::Error + Send + Sync> =
        match tokio::time::timeout(WAIT_TIMEOUT, client.flush()).await {
            Err(_) => format!(
                "{what} could not flush within {WAIT_TIMEOUT:?}: {}",
                describe_events(logs)
            )
            .into(),
            Ok(Err(error)) => {
                format!("{what} flush failed: {error}: {}", describe_events(logs)).into()
            }
            Ok(Ok(())) => return Ok(()),
        };
    Err(error)
}

/// The bus-based twin of [`flush_publisher`]: the bus rides core NATS
/// publish on its underlying client, exposed as the escape hatch. The
/// bus wires no client event log, so the failure path carries the
/// connection state instead.
async fn flush_bus(bus: &EventBus) -> TestResult {
    let error: Box<dyn std::error::Error + Send + Sync> =
        match tokio::time::timeout(WAIT_TIMEOUT, bus.client().flush()).await {
            Err(_) => format!(
                "the bus client could not flush within {WAIT_TIMEOUT:?}: connection state {:?}",
                bus.connection_state()
            )
            .into(),
            Ok(Err(error)) => format!(
                "the bus client flush failed: {error}: connection state {:?}",
                bus.connection_state()
            )
            .into(),
            Ok(Ok(())) => return Ok(()),
        };
    Err(error)
}

/// Awaits the next delivery on a raw subscription within
/// [`WAIT_TIMEOUT`], failing on every path with the clients' recorded
/// connection events — the diagnosable form of the allow-list wait (the
/// bare `Elapsed(())` failure class of the CI incident).
async fn next_delivery(
    what: &str,
    subscription: &mut nats::Subscriber,
    logs: &[(&str, &EventLog)],
) -> nats::Message {
    match tokio::time::timeout(WAIT_TIMEOUT, subscription.next()).await {
        Ok(Some(message)) => message,
        Ok(None) => panic!("{what}: the subscription closed: {}", describe_events(logs)),
        Err(_) => panic!(
            "{what} did not arrive within {WAIT_TIMEOUT:?}: {}",
            describe_events(logs)
        ),
    }
}

/// A server-side subscription barrier for the cross-connection proofs: core
/// NATS orders commands only PER connection, so this client's SUB and another
/// connection's PUBLISH are processed independently and a loaded server can
/// run the PUBLISH first — the at-most-once message is then silently dropped
/// and only the bounded wait expires (the main-CI flake of run 48536009710:
/// both clients `[Connected]`, no server error, nothing delivered). `flush`
/// cannot order them either — verified against the async-nats 0.50 source,
/// its observer completes when the write buffer reaches the socket (a
/// client-side write barrier, no PING/PONG round-trip). What does order them
/// is this connection's own command stream: the server processes it in
/// order, so publishing a sentinel on THIS connection and receiving it back
/// proves every command sent before it — the subscriptions under test — is
/// registered server-side (the probe pattern publisher_identity.rs and
/// command_guard.rs already use). Only then may the other connection publish.
async fn subscription_barrier(
    client: &nats::Client,
    own_subscription: &mut nats::Subscriber,
    logs: &[(&str, &EventLog)],
) -> TestResult {
    client.publish("spike.v0.barrier", "barrier".into()).await?;
    flush_publisher(client, "the barrier publisher", logs).await?;
    let sentinel = next_delivery("the subscription barrier", own_subscription, logs).await;
    assert_eq!(sentinel.payload.as_ref(), b"barrier");
    Ok(())
}

/// Polls a condition until it holds or the timeout elapses.
async fn wait_for(
    what: &str,
    timeout: Duration,
    mut condition: impl FnMut() -> bool,
) -> TestResult {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("timed out after {timeout:?} waiting for {what}").into())
}

/// A sample `env.created` payload for the bus roundtrips.
fn env_created(name: &str) -> EnvCreated {
    EnvCreated {
        env_id: Uuid::now_v7(),
        name: name.to_owned(),
        image: "python:3.13".to_owned(),
        metadata: Default::default(),
    }
}

/// Waits for the next event on a typed bus stream, failing the test on timeout.
async fn receive<T>(
    events: &mut (impl Stream<Item = SharedResult<Received<T>>> + Unpin),
) -> Received<T>
where
    T: serde::de::DeserializeOwned,
{
    tokio::time::timeout(WAIT_TIMEOUT, events.next())
        .await
        .expect("timed out waiting for a bus event")
        .expect("event stream ended")
        .expect("event should parse")
}

/// The standard NATS credentials file layout for a user JWT + seed, rendered
/// in memory for the credentials-file control test.
fn render_credentials_file(jwt: &str, seed: &str) -> String {
    format!(
        "-----BEGIN NATS USER JWT-----\n{jwt}\n------END NATS USER JWT------\n\n\
         ************************* IMPORTANT *************************\n\
         NKEY Seed printed below can be used to sign and prove identity.\n\
         NKEYs are sensitive and should be treated as secrets.\n\n\
         -----BEGIN USER NKEY SEED-----\n{seed}\n------END USER NKEY SEED------\n\
         -------------------------------------------------------------\n"
    )
}

// ---------------------------------------------------------------------------
// SP1 — server semantics.
// ---------------------------------------------------------------------------

/// SP1.1: a user JWT signed by the account signing key authenticates, and its
/// exact publish/subscribe allow lists are enforced by the server. Both
/// clients carry event logs, every publish is flushed and every delivery
/// wait prints the recorded client events on failure — the CI-incident
/// hardening, so a never-arriving publish surfaces the clients'
/// connection history instead of a bare `Elapsed(())` bound. Every
/// cross-connection publish is preceded by a [`subscription_barrier`] on the
/// receiving client: flush alone cannot prove the server registered the SUB
/// before the other connection's PUBLISH, and a loaded server that runs the
/// PUBLISH first silently drops the at-most-once message (the recurring
/// main-CI flake this barrier removes structurally).
#[tokio::test]
async fn a_signing_key_signed_user_jwt_authenticates_and_allow_lists_are_enforced() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let scoped = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        LONG_TTL,
    )?;
    let monitor = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty().publishing(">").subscribing(">"),
        LONG_TTL,
    )?;
    let scoped_log = EventLog::default();
    let scoped_client = jwt_options(&scoped)
        .event_callback(scoped_log.callback())
        .connect(&fixture.url)
        .await?;
    let monitor_log = EventLog::default();
    let monitor_client = jwt_options(&monitor)
        .event_callback(monitor_log.callback())
        .connect(&fixture.url)
        .await?;
    let logs = [("scoped", &scoped_log), ("monitor", &monitor_log)];

    let mut monitor_allowed = monitor_client.subscribe("spike.v0.>").await?;
    let mut monitor_forbidden = monitor_client.subscribe("audit.v0.>").await?;
    // SUB is fire-and-forget and flush only drains the client write buffer:
    // neither proves the server registered these subscriptions before the
    // scoped PUBLISH below. The barrier does — the monitor receives its own
    // sentinel only once the server has processed both SUBs (one connection's
    // commands are processed in order).
    subscription_barrier(&monitor_client, &mut monitor_allowed, &logs).await?;

    // Allowed: the scoped user publishes under spike.v0.>.
    scoped_client
        .publish("spike.v0.ping", "allowed".into())
        .await?;
    // PUBLISH is fire-and-forget too: flush the publisher so a dead
    // socket surfaces HERE, not as the silent 25 s wait below (the
    // CI-incident failure class)
    flush_publisher(&scoped_client, "the scoped client", &logs).await?;
    let message = next_delivery("the allowed publish", &mut monitor_allowed, &logs).await;
    assert_eq!(message.payload.as_ref(), b"allowed");

    // Forbidden publish: audit.v0.> is outside the allow list; the message
    // must never reach a subscriber that may listen there. The flush makes
    // the negative proof strict: the message provably reached the server,
    // so the silent window below is the server's enforcement, never a
    // lagging client socket.
    scoped_client
        .publish("audit.v0.trail", "forbidden".into())
        .await?;
    flush_publisher(&scoped_client, "the scoped client", &logs).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), monitor_forbidden.next())
            .await
            .is_err(),
        "a publish outside the JWT allow list must never arrive"
    );

    // Forbidden subscribe, same proof in the other direction. The scoped-side
    // barrier makes the negative proof strict: the server has answered the
    // scoped SUB (registered it or refused it) before the monitor publishes,
    // so a wrongly-registered subscription would deterministically deliver
    // instead of escaping through a processing race.
    let mut scoped_forbidden = scoped_client.subscribe("audit.v0.>").await?;
    let mut scoped_allowed = scoped_client.subscribe("spike.v0.>").await?;
    subscription_barrier(&scoped_client, &mut scoped_allowed, &logs).await?;
    // The scoped barrier's sentinel also matches monitor_allowed's wildcard:
    // drain that echo so the final delivery assertion reads exactly its own
    // message.
    let echo = next_delivery("the scoped barrier's echo", &mut monitor_allowed, &logs).await;
    assert_eq!(echo.payload.as_ref(), b"barrier");
    monitor_client
        .publish("audit.v0.trail", "monitor-only".into())
        .await?;
    flush_publisher(&monitor_client, "the monitor client", &logs).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), scoped_forbidden.next())
            .await
            .is_err(),
        "a subscribe outside the JWT allow list must never deliver"
    );

    // The violations did not kill the scoped connection.
    scoped_client
        .publish("spike.v0.pong", "still-allowed".into())
        .await?;
    flush_publisher(&scoped_client, "the scoped client", &logs).await?;
    let message = next_delivery(
        "the allowed publish after the violations",
        &mut monitor_allowed,
        &logs,
    )
    .await;
    assert_eq!(message.payload.as_ref(), b"still-allowed");
    Ok(())
}

/// SP1.2: the legacy self-signed account-type JWT (the pre-ADR-0021 mint
/// shape) is rejected at CONNECT by an operator-mode server.
#[tokio::test]
async fn the_legacy_self_signed_account_jwt_is_rejected_at_connect() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let legacy = legacy_mint(&Scope::empty().publishing(">").subscribing(">"), LONG_TTL)?;
    let seed = legacy.account_seed.clone();
    let error = expect_refusal(
        &fixture.url,
        nats::ConnectOptions::new().jwt(legacy.account_jwt.clone(), move |nonce| {
            let seed = seed.clone();
            async move {
                let key_pair = KeyPair::from_seed(&seed).map_err(nats::AuthError::new)?;
                key_pair.sign(&nonce).map_err(nats::AuthError::new)
            }
        }),
        "the legacy self-signed account JWT must be rejected",
    )
    .await?;
    assert_auth_refusal(&error, "legacy account JWT");
    assert!(
        !error.to_string().contains(&legacy.account_seed),
        "the refusal must not echo the seed: {error}"
    );
    Ok(())
}

/// SP1.3 (flag day): with an operator configured, a static user/password
/// client and an anonymous client are both rejected — there is no fallback
/// authentication left.
#[tokio::test]
async fn with_an_operator_password_and_anonymous_clients_are_rejected() -> TestResult {
    const PASSWORD: &str = "sp1-flagday-s3cret";
    let fixture = OperatorNats::start().await?;

    let error = expect_refusal(
        &fixture.url,
        nats::ConnectOptions::new().user_and_password("bridge".to_owned(), PASSWORD.to_owned()),
        "a static user/password client must be rejected under an operator",
    )
    .await?;
    assert_auth_refusal(&error, "static user/password");
    assert!(
        !error.to_string().contains(PASSWORD),
        "the refusal must not echo the password: {error}"
    );

    let error = expect_refusal(
        &fixture.url,
        nats::ConnectOptions::new(),
        "an anonymous client must be rejected under an operator",
    )
    .await?;
    assert_auth_refusal(&error, "anonymous");
    Ok(())
}

/// SP1.4: the server closes a live connection when its user JWT expires, and
/// a reconnect with the expired JWT is refused.
#[tokio::test]
async fn a_live_connection_is_closed_at_user_jwt_expiry_and_reconnect_is_refused() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty().publishing("spike.v0.>"),
        SHORT_TTL,
    )?;
    let log = EventLog::default();
    let _client = jwt_options(&user)
        .event_callback(log.callback())
        .connect(&fixture.url)
        .await?;
    wait_for("the initial connect event", Duration::from_secs(5), || {
        log.connected() == 1
    })
    .await?;

    // The client does nothing; the server must close the connection at exp.
    let dropped_at = Instant::now();
    wait_for(
        "the server to close the expired connection",
        WAIT_TIMEOUT,
        || log.disconnected() > 0,
    )
    .await?;
    let lived = dropped_at.elapsed();
    assert!(
        lived >= SHORT_TTL - Duration::from_secs(2),
        "the connection lived until the JWT expired, not less: {lived:?}"
    );

    // Reconnects with the same, now-expired JWT are refused. Expiry
    // enforcement has one-second granularity: within the wall-clock second of
    // `exp` a reconnect can transiently complete the handshake before the
    // server's expiry timer kills it, so the count is taken only after that
    // second has passed — from then on no new connection may appear, while
    // refused attempts keep accruing as client errors.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let connected_after_exp = log.connected();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        log.connected(),
        connected_after_exp,
        "an expired JWT must never reconnect past its expiry second: {}",
        log.describe()
    );
    assert!(
        log.count(|event| matches!(event, nats::Event::ClientError(_))) > 0,
        "the refused reconnect attempts surface as client errors: {}",
        log.describe()
    );

    // And an explicit fresh connect with the expired JWT is refused at once.
    let error = expect_refusal(
        &fixture.url,
        jwt_options(&user),
        "an expired user JWT must be refused at CONNECT",
    )
    .await?;
    assert_auth_refusal(&error, "expired user JWT");
    assert!(
        !error.to_string().contains(&user.user_jwt),
        "the refusal must not echo the JWT: {error}"
    );
    Ok(())
}

/// SP1.5: `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE` with `revocations` closes the
/// live connection quickly and refuses the revoked JWT; rebuilding the account
/// JWT without the entry after the old JWT's expiry is safe.
#[tokio::test]
async fn claims_update_revocation_closes_the_live_connection_and_a_clean_rebuild_is_safe()
-> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        Duration::from_secs(8),
    )?;
    let log = EventLog::default();
    let client = jwt_options(&user)
        .event_callback(log.callback())
        .connect(&fixture.url)
        .await?;
    client.publish("spike.v0.before", "alive".into()).await?;

    // The revocation timestamp must be strictly after the JWT `iat`.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let revoked_at = Utc::now().timestamp();
    let mut revocation_map = serde_json::Map::new();
    revocation_map.insert(user.user_public_key.clone(), json!(revoked_at));
    let revocations = serde_json::Value::Object(revocation_map);
    let start = Instant::now();
    fixture
        .push_account(
            &sys,
            &account,
            &[signing_key.public_key()],
            Some(revocations),
        )
        .await?;
    wait_for(
        "the revocation to close the live connection",
        Duration::from_secs(10),
        || log.disconnected() > 0,
    )
    .await?;
    eprintln!(
        "revocation closed the live connection in {:?}",
        start.elapsed()
    );

    // The revoked JWT is refused on reconnect.
    let error = expect_refusal(
        &fixture.url,
        jwt_options(&user),
        "a revoked user JWT must be refused at CONNECT",
    )
    .await?;
    assert_auth_refusal(&error, "revoked user JWT");

    // Wait out the old JWT, then rebuild the account JWT without the entry.
    let remaining = user.expires_at - Utc::now();
    if let Ok(remaining) = remaining.to_std() {
        tokio::time::sleep(remaining + Duration::from_millis(1500)).await;
    }
    fixture
        .push_account(&sys, &account, &[signing_key.public_key()], None)
        .await?;

    // The old JWT stays refused (expired now — the entry's removal resurrects
    // nothing), and a freshly minted JWT on the same user identity connects.
    let error = expect_refusal(
        &fixture.url,
        jwt_options(&user),
        "the expired pre-revocation JWT must stay refused",
    )
    .await?;
    assert_auth_refusal(&error, "expired pre-revocation JWT");

    let fresh = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        Some(&user.user_seed),
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        LONG_TTL,
    )?;
    assert_eq!(fresh.user_public_key, user.user_public_key);
    let fresh_log = EventLog::default();
    let fresh_client = jwt_options(&fresh)
        .event_callback(fresh_log.callback())
        .connect(&fixture.url)
        .await?;
    let mut subscriber = fresh_client.subscribe("spike.v0.>").await?;
    fresh_client.flush().await?;
    fresh_client
        .publish("spike.v0.after", "safe".into())
        .await?;
    flush_publisher(&fresh_client, "the fresh client", &[("fresh", &fresh_log)]).await?;
    let message = next_delivery(
        "the fresh JWT's publish after the clean rebuild",
        &mut subscriber,
        &[("fresh", &fresh_log)],
    )
    .await;
    assert_eq!(message.payload.as_ref(), b"safe");
    Ok(())
}

/// SP1.6: removing the account signing key from the account JWT evicts the
/// live client it signed, and that client's JWT is refused from then on.
#[tokio::test]
async fn removing_the_account_signing_key_evicts_the_live_client_it_signed() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty().publishing("spike.v0.>"),
        LONG_TTL,
    )?;
    let log = EventLog::default();
    let client = jwt_options(&user)
        .event_callback(log.callback())
        .connect(&fixture.url)
        .await?;
    client.publish("spike.v0.before", "alive".into()).await?;

    // Rotate the account JWT to an empty signing-key set: the key that signed
    // the live user's JWT is no longer trusted.
    fixture.push_account(&sys, &account, &[], None).await?;
    wait_for(
        "the signing-key removal to evict the live connection",
        Duration::from_secs(10),
        || log.disconnected() > 0,
    )
    .await?;

    let error = expect_refusal(
        &fixture.url,
        jwt_options(&user),
        "a JWT signed by a removed signing key must be refused",
    )
    .await?;
    assert_auth_refusal(&error, "removed signing key");
    Ok(())
}

// ---------------------------------------------------------------------------
// SP2 — client mechanics with async-nats 0.50.
// ---------------------------------------------------------------------------

/// SP2 (treatment): a client built on `with_auth_callback` recovers on its own
/// after being dropped at JWT expiry, once the callback starts returning a
/// fresh JWT — same client, nothing on disk.
#[tokio::test]
async fn an_auth_callback_client_recovers_after_expiry_with_a_fresh_jwt() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        SHORT_TTL,
    )?;
    let slot = Arc::new(RwLock::new((user.user_jwt.clone(), user.user_seed.clone())));
    let log = EventLog::default();
    let client = nats::ConnectOptions::with_auth_callback({
        let slot = slot.clone();
        move |nonce| {
            let slot = slot.clone();
            async move {
                let (jwt, seed) = slot.read().expect("credential slot").clone();
                let key_pair = KeyPair::from_seed(&seed).map_err(nats::AuthError::new)?;
                let signature = key_pair.sign(&nonce).map_err(nats::AuthError::new)?;
                let mut auth = nats::Auth::new();
                auth.jwt = Some(jwt);
                auth.signature = Some(signature);
                Ok(auth)
            }
        }
    })
    .event_callback(log.callback())
    .max_reconnects(None)
    .connect(&fixture.url)
    .await?;

    // Alive before expiry.
    let mut subscriber = client.subscribe("spike.v0.>").await?;
    client.flush().await?;
    client.publish("spike.v0.before", "alive".into()).await?;
    flush_publisher(&client, "the auth-callback client", &[("client", &log)]).await?;
    let message = next_delivery(
        "the pre-expiry publish",
        &mut subscriber,
        &[("client", &log)],
    )
    .await;
    assert_eq!(message.payload.as_ref(), b"alive");

    // Dropped at expiry; reconnects with the stale JWT keep being refused
    // (past the one-second expiry granularity — see the SP1 expiry test).
    wait_for(
        "the server to close the expired connection",
        WAIT_TIMEOUT,
        || log.disconnected() > 0,
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let connected_after_exp = log.connected();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        log.connected(),
        connected_after_exp,
        "the stale JWT must not reconnect past its expiry second: {}",
        log.describe()
    );

    // The renewal loop refreshes the in-memory material; the same client
    // recovers on a later attempt — no rebuild, no file.
    let fresh = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        Some(&user.user_seed),
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        LONG_TTL,
    )?;
    *slot.write().expect("credential slot") = (fresh.user_jwt.clone(), fresh.user_seed.clone());
    wait_for(
        "the client to recover with the fresh JWT",
        WAIT_TIMEOUT,
        || log.connected() > connected_after_exp,
    )
    .await?;

    client.publish("spike.v0.after", "recovered".into()).await?;
    flush_publisher(&client, "the auth-callback client", &[("client", &log)]).await?;
    let message = next_delivery(
        "the post-recovery publish",
        &mut subscriber,
        &[("client", &log)],
    )
    .await;
    assert_eq!(message.payload.as_ref(), b"recovered");
    Ok(())
}

/// SP2 (control): a credentials-file client never recovers — the file is read
/// once at options build, so even rewriting it with a fresh JWT changes
/// nothing for the running client.
#[tokio::test]
async fn a_credentials_file_client_does_not_recover_after_expiry() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;
    let scope = Scope::empty()
        .publishing("spike.v0.>")
        .subscribing("spike.v0.>");

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &scope,
        SHORT_TTL,
    )?;
    let path = std::env::temp_dir().join(format!("spike-{}.creds", Uuid::now_v7()));
    std::fs::write(
        &path,
        render_credentials_file(&user.user_jwt, &user.user_seed),
    )?;

    let bus = EventBus::connect(BusOptions::new(&fixture.url).with_credentials_file(&path)).await?;
    let filter = SubjectFilter::new("spike.v0.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;
    let envelope = EventEnvelope::new("spike", env_created("before"));
    let subject = Subject::new("spike", Version::V0, "ping")?;
    bus.publish(&subject, &envelope).await?;
    // the bus's underlying client gets the same flush discipline (the
    // bus wires no event log; the failure path carries the state)
    flush_bus(&bus).await?;
    let received = receive(&mut events).await;
    assert_eq!(received.envelope.id, envelope.id);

    // Dropped at expiry.
    wait_for(
        "the server to close the expired connection",
        WAIT_TIMEOUT,
        || bus.connection_state() != nats::connection::State::Connected,
    )
    .await?;

    // Even a fresh JWT in the file changes nothing: it was read once.
    let fresh = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        Some(&user.user_seed),
        &scope,
        LONG_TTL,
    )?;
    std::fs::write(
        &path,
        render_credentials_file(&fresh.user_jwt, &fresh.user_seed),
    )?;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_ne!(
        bus.connection_state(),
        nats::connection::State::Connected,
        "a credentials-file client must not recover: the file is read at options build only"
    );

    // And nothing published while dead reaches a live subscriber.
    let monitor = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty().publishing(">").subscribing(">"),
        LONG_TTL,
    )?;
    let monitor_client = connect_user(&fixture.url, &monitor).await?;
    let mut monitor_events = monitor_client.subscribe("spike.v0.>").await?;
    monitor_client.flush().await?;
    // no flush of the bus here, by design: this publisher is EXPECTED
    // dead and its silence IS the assertion — flushing it would wait on
    // a reconnect that must never come
    bus.publish(
        &subject,
        &EventEnvelope::new("spike", env_created("buffered")),
    )
    .await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), monitor_events.next())
            .await
            .is_err(),
        "a dead credentials-file client must not deliver"
    );

    drop(events);
    drop(bus);
    std::fs::remove_file(&path).ok();
    Ok(())
}

/// SP2 (the hardening pin): a publish against a STOPPED server surfaces
/// at the flush — fast, as an ERROR, with the client events recorded —
/// never as the silent bounded wait at a delivery assertion (the
/// CI-incident class: `the allowed publish must arrive: Elapsed(())`
/// carried no diagnosis). async-nats' default reconnect budget is
/// unbounded, which is exactly why the flush hardening bounds it: this
/// client gets a small budget and a tight connect timeout — a stopped
/// container's published port can BLACK-HOLE instead of refusing (the
/// dial hangs to the connect timeout) — so the budget is spent quickly
/// and the flush errors instead of hanging.
#[tokio::test]
async fn a_publish_against_a_stopped_server_surfaces_at_the_flush() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;
    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty()
            .publishing("spike.v0.>")
            .subscribing("spike.v0.>"),
        LONG_TTL,
    )?;
    let log = EventLog::default();
    let client = jwt_options(&user)
        .event_callback(log.callback())
        .max_reconnects(3)
        .connection_timeout(Duration::from_secs(1))
        .reconnect_delay_callback(|_| Duration::from_secs(1))
        .connect(&fixture.url)
        .await?;

    // healthy first: a publish, flushed and delivered
    let mut subscriber = client.subscribe("spike.v0.>").await?;
    client.flush().await?;
    client.publish("spike.v0.before", "alive".into()).await?;
    flush_publisher(&client, "the client", &[("client", &log)]).await?;
    let message = next_delivery("the pre-stop publish", &mut subscriber, &[("client", &log)]).await;
    assert_eq!(message.payload.as_ref(), b"alive");

    // the server dies; the client sees it
    fixture.stop().await?;
    wait_for(
        "the client to see the stopped server",
        Duration::from_secs(10),
        || log.disconnected() > 0,
    )
    .await?;

    // the publish STILL SUCCEEDS — async-nats buffers it silently on the
    // dead connection; this is exactly the silent-wait class the flush
    // exists to surface
    client.publish("spike.v0.after", "dead".into()).await?;

    // the flush surfaces the failure well inside the 25 s wait class,
    // and the recorded events explain it
    let start = Instant::now();
    let flushed = tokio::time::timeout(Duration::from_secs(15), client.flush()).await;
    assert!(
        matches!(&flushed, Ok(Err(_))),
        "the flush must surface the dead client: {flushed:?}: {}",
        log.describe()
    );
    assert!(
        start.elapsed() < WAIT_TIMEOUT,
        "the flush surfaced the failure inside the bounded-wait class: {:?}",
        start.elapsed()
    );
    assert!(
        log.count(|event| matches!(event, nats::Event::ClientError(_))) > 0,
        "the refused reconnect attempts are recorded for the diagnosis: {}",
        log.describe()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// SP3 — the production-shaped seam: iam `mint_user` + `with_auth_credential`.
// ---------------------------------------------------------------------------

/// SP3: the bus's in-memory auth credential recovers after a drop at expiry
/// when the owner swaps in a fresh JWT — same `EventBus`, nothing on disk.
#[tokio::test]
async fn the_bus_auth_credential_recovers_after_expiry_without_a_rebuild() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;
    let scope = Scope::empty()
        .publishing("spike.v0.>")
        .subscribing("spike.v0.>");

    let user = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &scope,
        SHORT_TTL,
    )?;
    let credential = AuthCredential::new(user.user_jwt.clone(), user.user_seed.clone());
    let bus = EventBus::connect(
        BusOptions::new(&fixture.url)
            .with_name("sp3-spike")
            .with_auth_credential(credential.clone()),
    )
    .await?;

    let filter = SubjectFilter::new("spike.v0.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;
    let subject = Subject::new("spike", Version::V0, "ping")?;
    let envelope = EventEnvelope::new("spike", env_created("before"));
    bus.publish(&subject, &envelope).await?;
    flush_bus(&bus).await?;
    let received = receive(&mut events).await;
    assert_eq!(received.envelope.id, envelope.id);

    // Dropped at expiry.
    wait_for(
        "the server to close the expired connection",
        WAIT_TIMEOUT,
        || bus.connection_state() != nats::connection::State::Connected,
    )
    .await?;

    // Renewal swaps the in-memory material; the same bus recovers.
    let fresh = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        Some(&user.user_seed),
        &scope,
        LONG_TTL,
    )?;
    credential.update(fresh.user_jwt.clone(), fresh.user_seed.clone());
    wait_for(
        "the bus to recover with the fresh credential",
        WAIT_TIMEOUT,
        || bus.connection_state() == nats::connection::State::Connected,
    )
    .await?;

    let envelope = EventEnvelope::new("spike", env_created("after"));
    bus.publish(&subject, &envelope).await?;
    flush_bus(&bus).await?;
    let received = receive(&mut events).await;
    assert_eq!(received.envelope.id, envelope.id);
    Ok(())
}

/// SP3: with an auth credential the bounded initial-connect retry keeps its
/// semantics — an authentication refusal fails at once, never retried, and the
/// error never echoes the credential.
#[tokio::test]
async fn the_bus_auth_credential_keeps_the_fail_fast_refusal_semantics() -> TestResult {
    let fixture = OperatorNats::start().await?;
    let sys = fixture.sys_client().await?;
    let (account, signing_key) = fixture.provision_account(&sys).await?;

    let expired = mint_user_jwt(
        Uuid::now_v7(),
        &account.public_key(),
        &signing_key.seed()?,
        None,
        &Scope::empty().publishing("spike.v0.>"),
        Duration::from_secs(1),
    )?;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let start = Instant::now();
    let error = EventBus::connect(
        BusOptions::new(&fixture.url)
            .with_auth_credential(AuthCredential::new(
                expired.user_jwt.clone(),
                expired.user_seed.clone(),
            ))
            .with_initial_connect_retry(3, Duration::from_secs(5)),
    )
    .await
    .err()
    .expect("an expired credential must be refused");
    let message = error.to_string();
    eprintln!("expired credential via bus: {message}");
    assert!(
        message.contains("authorization"),
        "expected an authorization failure, got: {message}"
    );
    assert!(
        !message.contains("retries"),
        "an authorization refusal spends no retry budget: {message}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the refusal was immediate, not retried: {:?}",
        start.elapsed()
    );
    assert!(
        !message.contains(&expired.user_jwt),
        "the error must not echo the JWT: {message}"
    );
    Ok(())
}
