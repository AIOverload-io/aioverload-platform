//! The reusable official-connector assembly (GitHub first) shared by the
//! standalone daemon and the `aioverload-app` control plane (ADR-0038 §4/§9,
//! ADR-0039 §4).
//!
//! Each vendor keeps its own store, credentials, action consumer and
//! retention loops. Passive coexistence starts zero consumers or sweeps and
//! mounts only the side-effect-free HMAC verification endpoint.

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::tracing;
use axum::Router;
use tokio::task::JoinHandle;

use crate::consumer::{self, Timing};
use crate::github::actions::{self, GithubActions};
use crate::github::client::{GithubClient, warn_if_insecure_api_base};
use crate::github::comment::CommentHandler;
use crate::github::config::GithubConnectorConfig;
use crate::github::publish::PublishHandler;
use crate::github::retention::RetentionLoops;
use crate::github::snapshot::SnapshotHandler;
use crate::github::trigger::TriggerState;
use crate::github::{SERVICE, contracts, manifest};
use crate::guard::IamProofMinter;
use crate::store::ConnectorStore;

/// The assembled official GitHub connector module.
pub struct GithubConnectorModule {
    /// The validated configuration.
    pub config: Arc<GithubConnectorConfig>,
    /// The connector's own store (delivery ledger and command journal).
    pub store: ConnectorStore,
    /// The connected event bus.
    pub bus: aioverload_events::EventBus,
    /// The action handlers, present only when App credentials are configured
    /// (always in active mode; optional in passive read-only mode).
    actions: Option<Arc<GithubActions>>,
    /// The command guard over the connector journal.
    command_guard: Arc<aioverload_events::command_guard::CommandGuard>,
}

impl GithubConnectorModule {
    /// Assembles the module. `active` requires the full App credential set,
    /// migrates the store and prepares the action handlers; `passive` runs
    /// no migration and needs no App private key.
    ///
    /// # Errors
    ///
    /// Returns any config, manifest, store, bus, key or client error.
    pub async fn assemble(config: GithubConnectorConfig, active: bool) -> SharedResult<Self> {
        if active {
            config.validate()?;
        } else {
            if config.events.nats_url.is_none() {
                return Err("events.nats_url is required".into());
            }
            config.events.validate()?;
            if config.db.url.trim().is_empty()
                || config.guard.iam_url.trim().is_empty()
                || config.guard.token_public_key.trim().is_empty()
            {
                return Err("db.url, guard.iam_url and guard.token_public_key are required".into());
            }
        }
        manifest::ConnectorManifest::github().validate()?;
        warn_if_insecure_api_base(&config.github.api_base);

        let store = if active {
            ConnectorStore::connect_and_migrate(
                &config.db.url,
                Duration::from_millis(config.journal.lease_ms),
            )
            .await?
        } else {
            let pool = crate::store::connect(&config.db.url).await?;
            ConnectorStore::new(pool, Duration::from_millis(config.journal.lease_ms))
        };
        let bus = aioverload_events::EventBus::connect(config.events.bus_options(SERVICE)?).await?;

        let (schema, policies) = contracts::committed_cedar()?;
        let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
        policy_store.reload(&schema, &policies)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
        let verifier =
            aioverload_iam::token::TokenVerifier::from_public_key(&config.guard.token_public_key)?;
        let delegations = crate::guard::IamDelegationSource::new(
            &config.guard.iam_url,
            Duration::from_millis(config.guard.iam_connect_timeout_ms),
            Duration::from_millis(config.guard.iam_timeout_ms),
        )?;
        let command_guard = Arc::new(consumer::assemble_guard(
            verifier,
            delegations,
            authorizer,
            Arc::new(aioverload_iam::OutboxAuditSink::new(store.clone(), SERVICE)),
            store.clone(),
            bus.clone(),
            SERVICE,
            actions::registry()?,
        ));

        let objects: Option<Arc<dyn ObjectStore>> = match &config.objects.s3 {
            Some(s3) => Some(Arc::new(s3.client()?)),
            None => None,
        };
        let actions = match &config.github.private_key {
            Some(key) => {
                let client = GithubClient::new(
                    &config.github.api_base,
                    &config.github.app_id,
                    key.expose(),
                )?;
                let timing = Timing::default();
                let repositories = Arc::new(config.github.repositories.clone());
                Some(Arc::new(GithubActions::new(
                    store.clone(),
                    bus.clone(),
                    timing,
                    CommentHandler::new(client.clone(), timing),
                    SnapshotHandler::new(
                        client.clone(),
                        timing,
                        repositories.clone(),
                        objects.clone(),
                        store.clone(),
                        config.retention,
                    ),
                    PublishHandler::new(
                        client,
                        timing,
                        repositories,
                        objects,
                        config.objects.change_set_prefix.clone(),
                    ),
                )))
            }
            None if active => return Err("github.private_key is required".into()),
            None => None,
        };

        Ok(Self {
            config: Arc::new(config),
            store,
            bus,
            actions,
            command_guard,
        })
    }

    /// The webhook ingress router without `/healthz`. In passive mode only
    /// `/webhooks/github/verify` is mounted (no delivery ledger writes).
    pub fn router(&self, read_only: bool) -> SharedResult<Router> {
        let service_token = self
            .config
            .iam
            .service_token
            .as_ref()
            .map(|token| token.expose().to_string())
            .unwrap_or_default();
        let minter: Arc<dyn aioverload_events::command::ProofMinter> = Arc::new(
            IamProofMinter::new(&self.config.guard.iam_url, service_token)?,
        );
        let state = Arc::new(TriggerState {
            store: self.store.clone(),
            import: crate::import::ImportClient::new(self.bus.clone(), minter, SERVICE),
            config: self.config.clone(),
        });
        Ok(crate::github::trigger::router(state, read_only))
    }

    /// Arms the durable GitHub action consumer and the opt-in snapshot
    /// retention loop. Active worker role only.
    ///
    /// # Errors
    ///
    /// Returns an error when the action consumer cannot start.
    pub async fn start_workers(&self) -> SharedResult<GithubConnectorWorkers> {
        let actions = self
            .actions
            .clone()
            .ok_or("github.private_key is required to run the action consumer")?;
        let timing = Timing::default();
        let action_task = actions::serve(
            self.command_guard.clone(),
            actions,
            self.bus.clone(),
            timing.ack_wait,
        )
        .await?;
        let objects: Option<Arc<dyn ObjectStore>> = match &self.config.objects.s3 {
            Some(s3) => Some(Arc::new(s3.client()?)),
            None => None,
        };
        let owner = format!("{SERVICE}/{}", uuid::Uuid::now_v7().simple());
        let (outbox_shutdown, outbox_stopping) = tokio::sync::watch::channel(false);
        let outbox_task = aioverload_events::outbox::spawn_relay(
            aioverload_events::outbox::OutboxRelay::new(
                self.store.clone(),
                self.bus.clone(),
                owner.clone(),
            ),
            outbox_stopping,
        );
        let retention_loops =
            RetentionLoops::start(self.store.clone(), objects, self.config.retention, owner);
        tracing::info!(
            stream = actions::ACTION_STREAM,
            durable = actions::ACTION_DURABLE,
            "serving the github action face"
        );
        Ok(GithubConnectorWorkers {
            outbox_shutdown,
            outbox_task,
            action_task,
            retention_loops,
        })
    }
}

/// The background workers of an active GitHub connector module.
pub struct GithubConnectorWorkers {
    outbox_shutdown: tokio::sync::watch::Sender<bool>,
    outbox_task: JoinHandle<()>,
    action_task: JoinHandle<()>,
    retention_loops: RetentionLoops,
}

impl GithubConnectorWorkers {
    /// Stops the retention loop and outbox relay between passes and aborts
    /// the consumer.
    pub async fn shutdown(self) {
        let _ = self.outbox_shutdown.send(true);
        self.retention_loops.shutdown().await;
        let _ = self.outbox_task.await;
        self.action_task.abort();
    }
}
