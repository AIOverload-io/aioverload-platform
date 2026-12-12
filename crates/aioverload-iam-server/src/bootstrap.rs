//! The reusable IAM assembly shared by the standalone daemon and the
//! `aioverload-app` control plane (ADR-0038 §7/§9, ADR-0039 §4).
//!
//! [`IamModule::assemble`] builds the token authority, store, guard and
//! in-process Cedar contracts. In `active` mode it syncs the composed
//! contracts into Postgres, bootstraps the day-one admin and arms the
//! background workers; in `passive` mode it performs zero writes and loads
//! the policy snapshot read-only (falling back to the in-memory generated
//! baseline when the store has none yet).

use std::sync::Arc;
use std::time::Duration;

use aioverload_iam::TokenAuthority;
use aioverload_iam::guard::RouteContract;
use aioverload_iam::policy::PolicyText;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use axum::Router;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::policy_gen;
use crate::state::{AppState, Config, SERVICE_NAME, ServerAudit};

/// The assembled IAM module.
pub struct IamModule {
    /// The shared IAM state.
    pub state: Arc<AppState>,
}

impl IamModule {
    /// Assembles the module over `config` plus the hosting application's
    /// additional route contracts (so `policy_gen` generates one schema and
    /// baseline covering every hosted module in process).
    ///
    /// # Errors
    ///
    /// Returns any config, store, key, contract or Cedar error.
    pub async fn assemble(
        config: Config,
        extra_contracts: Vec<RouteContract>,
        active: bool,
    ) -> SharedResult<Self> {
        config.validate()?;
        let pool = crate::db::connect(&config.db.url).await?;
        if active {
            crate::db::migrate(&pool).await?;
        }
        let store = crate::db::Store::new(pool);

        let tokens = token_authority(&config)?;
        let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
        let publisher = match &config.nats.url {
            Some(_) => {
                let bus = aioverload_events::bus::EventBus::connect(
                    config.nats.bus_options(SERVICE_NAME)?,
                )
                .await?;
                Some(aioverload_iam::audit::AuditPublisher::new(
                    bus,
                    SERVICE_NAME,
                ))
            }
            None => None,
        };
        let audit = Arc::new(ServerAudit::new(store.clone(), publisher));
        let operator = config
            .operator
            .as_ref()
            .map(|operator| operator.build().map(Arc::new))
            .transpose()?;
        let state = Arc::new(AppState::new(
            config,
            store.pool().clone(),
            tokens,
            policies,
            audit,
            operator,
        ));

        let mut contracts = crate::openapi::contracts()?;
        contracts.extend(extra_contracts);
        let generated = policy_gen::generate(&contracts)?;
        if active {
            policy_gen::sync_to_store(&state.store, &generated).await?;
            crate::reload_policies(&state).await?;
            bootstrap_admin(&state).await?;
            tracing::info!(
                policies = generated.policies.len(),
                "cedar policies generated from route contracts and loaded"
            );
        } else {
            match crate::reload_policies(&state).await {
                Ok(()) => {}
                Err(error) => {
                    tracing::warn!(error = %error, "no stored Cedar snapshot yet; loading the generated baseline in memory without writing");
                    let texts: Vec<PolicyText> = generated
                        .policies
                        .iter()
                        .map(|policy| PolicyText {
                            id: policy.id.clone(),
                            cedar: policy.cedar.clone(),
                        })
                        .collect();
                    state.policies.reload(&generated.schema, &texts)?;
                }
            }
        }

        Ok(Self { state })
    }

    /// The guarded `/v0` router: `read_only` mounts only the token-exchange
    /// door and the read routes (passive data-protection mode).
    ///
    /// # Errors
    ///
    /// Returns an error on contract drift.
    pub fn router(&self, read_only: bool) -> SharedResult<Router> {
        crate::router(self.state.clone(), read_only)
    }

    /// Arms the policy hot-reload loop, the platform audit subscriber and
    /// the opt-in audit retention loop. Active worker role only.
    pub fn start_workers(&self) -> IamWorkers {
        let state = self.state.clone();
        let reload = tokio::spawn(async move {
            let interval = Duration::from_secs(state.config.policy.reload_seconds.max(1));
            loop {
                tokio::time::sleep(interval).await;
                if let Err(error) = crate::reload_policies(&state).await {
                    tracing::warn!(error = %error, "the policy reload failed; serving the last good snapshot");
                }
            }
        });
        let audit_subscriber = crate::spawn_audit_subscriber(self.state.clone());
        let retention = crate::audit_retention::spawn_loop(
            self.state.store.clone(),
            self.state.config.audit_retention,
        );
        IamWorkers {
            reload,
            audit_subscriber,
            retention,
        }
    }
}

/// The background workers of an active IAM module.
pub struct IamWorkers {
    reload: JoinHandle<()>,
    audit_subscriber: Option<JoinHandle<()>>,
    retention: Option<JoinHandle<()>>,
}

impl IamWorkers {
    /// Stops the background loops.
    pub fn shutdown(self) {
        self.reload.abort();
        if let Some(task) = self.audit_subscriber {
            task.abort();
        }
        if let Some(task) = self.retention {
            task.abort();
        }
    }
}

fn token_authority(config: &Config) -> SharedResult<Arc<TokenAuthority>> {
    match (&config.token.signing_key, &config.token.signing_public_key) {
        (Some(secret), Some(public)) => {
            let authority = TokenAuthority::from_config(secret, public)?;
            Ok(Arc::new(authority))
        }
        (None, None) => {
            let authority = TokenAuthority::generate()?;
            let (secret, public) = authority.to_config();
            tracing::warn!(
                "no token signing key is configured; generated an ephemeral one. Set token.signing_key = \"{secret}\" and token.signing_public_key = \"{public}\" to keep tokens valid across restarts."
            );
            Ok(Arc::new(authority))
        }
        _ => {
            Err("token.signing_key and token.signing_public_key must be configured together".into())
        }
    }
}

async fn bootstrap_admin(state: &AppState) -> SharedResult<()> {
    if state.store.has_org_admin().await? {
        return Ok(());
    }
    let password = &state.config.bootstrap.admin_password;
    let hash = state.hasher.hash(password)?;
    let id = Uuid::now_v7();
    state
        .store
        .create_principal(id, "human", "admin", false, Some(&hash), None)
        .await?;
    state
        .store
        .grant_roles(id, &["org-admin".to_string()])
        .await?;
    tracing::warn!(
        "no org-admin existed; created the human principal `admin` with the bootstrap password. Change it now in any real deployment."
    );
    Ok(())
}
