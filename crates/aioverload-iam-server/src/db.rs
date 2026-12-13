//! The IAM store, SQL-first: queries live in `queries/*.sql`, compile-time
//! checked against the schema with the sqlx offline cache committed under
//! `server/.sqlx/` — types resolved at build time, no ORM.
//!
//! The Rust way of the sqlc philosophy: the query is the source of truth.
//! [`Store`] wraps the pool with typed functions, and implements the guard's
//! [`aioverload_iam::guard::PrincipalSource`] so fresh principal data reaches every
//! decision.

use aioverload_iam::audit::BoxFuture;
use aioverload_iam::guard::{DelegationRecord, PrincipalRecord, PrincipalSource};
use aioverload_iam::principal::PrincipalKind;
use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use aioverload_shared::SharedResult;

/// Runs the embedded migrations against the database.
///
/// # Errors
///
/// Returns an error when the database is unreachable or a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the IAM migrations: {e}"))?;
    Ok(())
}

/// Connects a pool with the platform's sane defaults.
///
/// # Errors
///
/// Returns an error when the database is unreachable.
pub async fn connect(url: &str) -> SharedResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .map_err(|e| format!("failed to connect to the IAM database: {e}"))?;
    Ok(pool)
}

/// One principal with fresh roles and scopes, as the guard loads it.
#[derive(Debug, sqlx::FromRow)]
pub struct PrincipalRow {
    /// The principal id.
    pub id: Uuid,
    /// The kind, as stored.
    pub kind: String,
    /// The name.
    pub name: String,
    /// Whether disabled.
    pub disabled: bool,
    /// Fresh roles; the aggregate is nullable in Postgres, empty when NULL.
    pub roles: Option<Vec<String>>,
    /// Fresh scopes (agents: their active delegation's scopes); nullable
    /// aggregate, empty when NULL.
    pub scopes: Option<Vec<String>>,
}

impl PrincipalRow {
    /// Parses the stored kind into the platform enum.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored kind is not one of the three.
    pub fn kind(&self) -> Result<PrincipalKind, String> {
        self.kind
            .parse()
            .map_err(|e| format!("the stored principal kind of `{}` is invalid: {e}", self.id))
    }

    /// Converts into the guard's record type.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored kind is invalid.
    pub fn into_record(self) -> SharedResult<PrincipalRecord> {
        Ok(PrincipalRecord {
            id: self.id,
            kind: self.kind()?,
            name: self.name,
            roles: self.roles.unwrap_or_default(),
            scopes: self.scopes.unwrap_or_default(),
            disabled: self.disabled,
        })
    }
}

/// A principal by name, with its password hash, for the exchange door.
#[derive(Debug, sqlx::FromRow)]
pub struct PrincipalByNameRow {
    /// The principal id.
    pub id: Uuid,
    /// The kind, as stored.
    pub kind: String,
    /// The name.
    pub name: String,
    /// Whether disabled.
    pub disabled: bool,
    /// The argon2id PHC string, when the principal has a password.
    pub password_hash: Option<String>,
    /// Fresh roles; nullable aggregate, empty when NULL.
    pub roles: Option<Vec<String>>,
    /// Fresh scopes; nullable aggregate, empty when NULL.
    pub scopes: Option<Vec<String>>,
}

/// A principal summary, for listings.
#[derive(Debug, sqlx::FromRow)]
pub struct PrincipalSummaryRow {
    /// The principal id.
    pub id: Uuid,
    /// The kind, as stored.
    pub kind: String,
    /// The name.
    pub name: String,
    /// Whether disabled.
    pub disabled: bool,
    /// When the principal was created.
    pub created_at: DateTime<Utc>,
}

/// One stored API key: never the plaintext, only its argon2id hash.
#[derive(Debug, sqlx::FromRow)]
pub struct ApiKeyRow {
    /// The key id.
    pub id: Uuid,
    /// The principal the key belongs to.
    pub principal_id: Uuid,
    /// The key name.
    pub name: String,
    /// The stored argon2id PHC string.
    pub hash: String,
    /// When the key was created.
    pub created_at: DateTime<Utc>,
    /// When the key was last used successfully.
    pub last_used_at: Option<DateTime<Utc>>,
    /// When the key was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// One delegation record, for the guard's chain check.
#[derive(Debug, sqlx::FromRow)]
pub struct DelegationRow {
    /// The delegation id.
    pub id: Uuid,
    /// The agent.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The delegator's stored kind.
    pub delegator_kind: String,
    /// The delegation's effective scopes: its grants narrowed to the
    /// delegator's current scopes (F3) — what the delegation grants now.
    /// Nullable only in the driver's describe (a computed expression); an
    /// actual NULL maps to the empty set — grants nothing, fail closed.
    pub scopes: Option<Vec<String>>,
    /// When the delegation expires.
    pub expires_at: DateTime<Utc>,
    /// When the delegation was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// One delegation summary, for principal reads.
#[derive(Debug, sqlx::FromRow)]
pub struct DelegationSummaryRow {
    /// The delegation id.
    pub id: Uuid,
    /// The agent.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The scopes as minted — the record of the grant; the effective
    /// scopes (what it grants now) are the introspection's truth.
    pub scopes: Vec<String>,
    /// When it was issued.
    pub issued_at: DateTime<Utc>,
    /// When it expires.
    pub expires_at: DateTime<Utc>,
    /// When it was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// One persisted audit event.
#[derive(Debug, sqlx::FromRow)]
pub struct AuditRow {
    /// The audit id (the decision id).
    pub id: Uuid,
    /// When it occurred.
    pub occurred_at: DateTime<Utc>,
    /// The kind, as stored.
    pub kind: String,
    /// The action.
    pub action: String,
    /// The resource.
    pub resource: String,
    /// The principal, when known.
    pub principal_id: Option<Uuid>,
    /// The reason, when recorded.
    pub reason: Option<String>,
    /// The emitting source.
    pub source: String,
    /// The context (actor, origin, method, path, ...).
    pub context: serde_json::Value,
}

/// One stored Cedar policy.
#[derive(Debug, sqlx::FromRow)]
pub struct CedarPolicyRow {
    /// The policy id.
    pub id: String,
    /// The Cedar source.
    pub policy_text: String,
    /// Whether generated from route contracts.
    pub generated: bool,
    /// Whether enabled.
    pub enabled: bool,
}

/// One deployment-credential binding (ADR-0021): public metadata only —
/// never a seed, a JWT or an API key.
#[derive(Debug, sqlx::FromRow)]
pub struct DeploymentCredentialRow {
    /// The launcher-generated deployment id (the binding key).
    pub deployment_id: Uuid,
    /// The verified owner: the caller (d1) or the delegation's delegator (d2).
    pub owner_id: Uuid,
    /// The deployment shape: `d1` or `d2`.
    pub shape: String,
    /// d2: the delegation the agent identity derived from.
    pub delegation_id: Option<Uuid>,
    /// d2: the agent principal, derived from the delegation.
    pub agent_id: Option<Uuid>,
    /// d2: the harness session coordinate the subjects were computed from.
    pub session_id: Option<Uuid>,
    /// The stable user nkey public key (the user JWT subject).
    pub user_public_key: String,
    /// The exact server-computed publish allow list.
    pub publish_subjects: Vec<String>,
    /// The exact server-computed subscribe allow list.
    pub subscribe_subjects: Vec<String>,
    /// When the binding was created.
    pub created_at: DateTime<Utc>,
    /// The exp of the last minted user JWT — the revocation-pruning horizon.
    pub expires_at: DateTime<Utc>,
    /// When the binding was revoked, when it was.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// A revoked binding, for the account-JWT rebuild.
#[derive(Debug, sqlx::FromRow)]
pub struct DeploymentRevocationRow {
    /// The revoked binding's stable user nkey public key.
    pub user_public_key: String,
    /// When the binding was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The exp of the last minted user JWT: the entry is pruned once past.
    pub expires_at: DateTime<Utc>,
}

/// A new binding to record, with its optional d2 agent API key — written in
/// one transaction so a failure never leaves a half-provisioned deployment.
pub struct NewDeploymentCredential {
    /// The launcher-generated deployment id.
    pub deployment_id: Uuid,
    /// The verified owner.
    pub owner_id: Uuid,
    /// `d1` or `d2`.
    pub shape: String,
    /// d2: the delegation.
    pub delegation_id: Option<Uuid>,
    /// d2: the agent principal.
    pub agent_id: Option<Uuid>,
    /// d2: the harness session coordinate.
    pub session_id: Option<Uuid>,
    /// The stable user nkey public key.
    pub user_public_key: String,
    /// The exact publish allow list.
    pub publish_subjects: Vec<String>,
    /// The exact subscribe allow list.
    pub subscribe_subjects: Vec<String>,
    /// The exp of the minted user JWT.
    pub expires_at: DateTime<Utc>,
    /// d2: the agent API key `(id, name, argon2id hash)` — never plaintext.
    pub api_key: Option<(Uuid, String, String)>,
}

/// One NATS subject grant of a scope, by direction.
#[derive(Debug, sqlx::FromRow)]
pub struct ScopeSubjectRow {
    /// `publish` or `subscribe`.
    pub direction: String,
    /// The NATS subject (wildcards allowed).
    pub subject: String,
}

/// The advisory-lock key of the last-admin critical section: the ascii
/// big-endian of `"iam.disb"`, one fixed constant so every removal path that
/// can produce the zero-enabled-org-admin state — the principal disable and
/// the org-admin role revocation — contends on the same key on every
/// connection (`pg_advisory_xact_lock`, released at commit or rollback). The
/// value is historical and never changes: the serialization domain is the
/// key, so every guarded path must share it.
pub const LAST_ADMIN_LOCK_KEY: i64 = 0x69616D2E64697362;

/// The outcome of a disable inside the advisory-lock critical section: what
/// happened, so the handler answers and audits the exact truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedDisable {
    /// This call disabled the principal (the audit kind is `revoked`).
    Disabled,
    /// The principal was already disabled — an idempotent replay (the
    /// audit kind is `allow`; nothing moved).
    AlreadyDisabled,
    /// Refused: the target is the last enabled org-admin, and disabling it
    /// would lock the organization out.
    RefusedLastAdmin,
    /// The principal is unknown — answered `404`, never an audited change.
    Unknown,
}

/// The outcome of a role revocation inside the advisory-lock critical
/// section: what happened, so the handler answers and audits the exact
/// truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedRoleRevoke {
    /// The revocation committed — including the replay of a role the
    /// principal does not hold, which deletes nothing and is never an error.
    Revoked,
    /// Refused: the revocation would strip org-admin from the last enabled
    /// org-admin, and the organization would be locked out.
    RefusedLastAdmin,
    /// The principal is unknown — answered `404`, never an audited change.
    Unknown,
}

/// The IAM store over Postgres.
#[derive(Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Wraps a connected pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Store { pool }
    }

    /// The underlying pool, for host wiring (migrations at boot, transactions).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Loads one principal by id with fresh roles and scopes.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn principal(&self, id: Uuid) -> SharedResult<Option<PrincipalRow>> {
        sqlx::query_file_as!(PrincipalRow, "queries/principal_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to load the principal `{id}`: {e}").into())
    }

    /// Loads one principal by name, with its password hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn principal_by_name(&self, name: &str) -> SharedResult<Option<PrincipalByNameRow>> {
        sqlx::query_file_as!(
            PrincipalByNameRow,
            "queries/principal_get_by_name.sql",
            name
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to load the principal `{name}`: {e}").into())
    }

    /// Lists every principal, light.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn principals(&self) -> SharedResult<Vec<PrincipalSummaryRow>> {
        sqlx::query_file_as!(PrincipalSummaryRow, "queries/principals_list.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to list the principals: {e}").into())
    }

    /// Creates a principal.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails (duplicate name, invalid kind).
    pub async fn create_principal(
        &self,
        id: Uuid,
        kind: &str,
        name: &str,
        disabled: bool,
        password_hash: Option<&str>,
        delegator_id: Option<Uuid>,
    ) -> SharedResult<DateTime<Utc>> {
        let created = sqlx::query_file!(
            "queries/principal_create.sql",
            id,
            kind,
            name,
            disabled,
            password_hash,
            delegator_id
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("failed to create the principal `{name}`: {e}"))?;
        Ok(created.created_at)
    }

    /// Disables one principal inside the advisory-lock critical section
    /// (F3, closing the F1+F2 residual window): the fresh target state,
    /// the last-admin count and the update are one serialized transaction,
    /// so two concurrent disables can never both pass the count and clear
    /// the last enabled org-admins. The sequence under
    /// [`pg_advisory_xact_lock`](LAST_ADMIN_LOCK_KEY): the fresh target state
    /// (disabled flag, org-admin role), the enabled-org-admins-beside count
    /// when the target is an enabled org-admin, and the first-writer-wins
    /// update — refused disables roll the transaction back, and the lock
    /// releases with it. The section is shared with the org-admin role
    /// revocation ([`Store::revoke_roles_guarded`]): every removal path that
    /// can produce the zero-enabled-admin state serializes on the one key,
    /// so a disable and a revocation can never interleave into the lockout
    /// either.
    ///
    /// # Errors
    ///
    /// Returns an error when the transaction fails; the caller fails
    /// closed (no disable happened).
    pub async fn disable_principal_guarded(&self, id: Uuid) -> SharedResult<GuardedDisable> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("failed to open the disable transaction: {e}"))?;
        sqlx::query_file!("queries/last_admin_lock.sql", LAST_ADMIN_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("failed to take the last-admin lock: {e}"))?;
        let Some(state) = sqlx::query_file!("queries/principal_guard_state.sql", id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("failed to read the disable target `{id}`: {e}"))?
        else {
            // Unknown principal: nothing was written; the lock releases with
            // the rolled-back transaction.
            tx.rollback()
                .await
                .map_err(|e| format!("failed to roll back the disable: {e}"))?;
            return Ok(GuardedDisable::Unknown);
        };
        // The last-admin lockout guard, defense in depth: an enabled
        // org-admin target falls only when another enabled org-admin
        // stands — decided on the fresh state under the lock.
        // EXISTS is never NULL; a NULL (an artifact of the driver's
        // describe, never a real row) reads as not-an-admin — the update
        // still runs under the lock, and the count guard is the org-admin
        // path's own protection.
        if !state.disabled && state.org_admin.unwrap_or(false) {
            let row = sqlx::query_file!("queries/org_admins_enabled_beside.sql", id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    format!("failed to count the enabled org-admins beside `{id}`: {e}")
                })?;
            if row.enabled_beside.unwrap_or(0) == 0 {
                // Fail closed: a count of zero (or a NULL that could only
                // be zero) refuses the disable; nothing was written.
                tx.rollback()
                    .await
                    .map_err(|e| format!("failed to roll back the disable: {e}"))?;
                return Ok(GuardedDisable::RefusedLastAdmin);
            }
        }
        let disabled = sqlx::query_file!("queries/principal_disable.sql", id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("failed to disable the principal `{id}`: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("failed to commit the disable transaction: {e}"))?;
        Ok(match disabled {
            Some(_) => GuardedDisable::Disabled,
            None => GuardedDisable::AlreadyDisabled,
        })
    }

    /// Enables one principal, first writer wins: the principal id when this
    /// call enabled it, `None` when it was already enabled — a duplicate
    /// call is an idempotent no-op. The id is the first-writer-wins signal;
    /// the fresh state for the answer is re-read after the write by the
    /// caller.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn enable_principal(&self, id: Uuid) -> SharedResult<Option<Uuid>> {
        let enabled = sqlx::query_file!("queries/principal_enable.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to enable the principal `{id}`: {e}"))?;
        Ok(enabled.map(|row| row.id))
    }

    /// The enabled org-admins beside one principal — the last-admin lockout
    /// guard: a disable or an org-admin role revocation that would leave
    /// this count at zero locks the organization out (no bootstrap runs
    /// while an org-admin exists, enabled or not).
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn enabled_org_admins_beside(&self, id: Uuid) -> SharedResult<i64> {
        let row = sqlx::query_file!("queries/org_admins_enabled_beside.sql", id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| format!("failed to count the enabled org-admins beside `{id}`: {e}"))?;
        // count(*) is never NULL over this join; zero is the refused state.
        Ok(row.enabled_beside.unwrap_or(0))
    }

    /// Grants roles to a principal.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails (unknown role).
    pub async fn grant_roles(&self, principal_id: Uuid, roles: &[String]) -> SharedResult<()> {
        if roles.is_empty() {
            return Ok(());
        }
        sqlx::query_file!("queries/principal_roles_grant.sql", principal_id, roles)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to grant the roles: {e}"))?;
        Ok(())
    }

    /// Revokes roles from a principal inside the advisory-lock critical
    /// section — the same [`pg_advisory_xact_lock`](LAST_ADMIN_LOCK_KEY)
    /// discipline as the disable path, so a role revocation can never
    /// interleave with a disable (or another revocation) into the
    /// zero-enabled-admin lockout. The fresh target state, the last-admin
    /// count and the delete are one serialized transaction: revoking
    /// `org-admin` from an enabled org-admin falls only when another
    /// enabled org-admin stands — decided on the fresh state under the
    /// lock. A target that does not hold the role (a replay) or is disabled
    /// never changes the enabled-admin count, so the count is read only on
    /// the path that can zero it, and a role the principal does not hold
    /// deletes nothing — an idempotent replay, never an error. An empty
    /// revocation set is a no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when the transaction fails; the caller fails
    /// closed (no revocation happened).
    pub async fn revoke_roles_guarded(
        &self,
        principal_id: Uuid,
        roles: &[String],
    ) -> SharedResult<GuardedRoleRevoke> {
        if roles.is_empty() {
            return Ok(GuardedRoleRevoke::Revoked);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("failed to open the role revocation transaction: {e}"))?;
        sqlx::query_file!("queries/last_admin_lock.sql", LAST_ADMIN_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("failed to take the last-admin lock: {e}"))?;
        let Some(state) = sqlx::query_file!("queries/principal_guard_state.sql", principal_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("failed to read the revocation target `{principal_id}`: {e}"))?
        else {
            // Unknown principal: nothing was written; the lock releases with
            // the rolled-back transaction.
            tx.rollback()
                .await
                .map_err(|e| format!("failed to roll back the role revocation: {e}"))?;
            return Ok(GuardedRoleRevoke::Unknown);
        };
        // The last-admin lockout guard, the disable path's own discipline:
        // the revocation removes org-admin only when the target holds it,
        // and an enabled org-admin target falls only when another enabled
        // org-admin stands — decided on the fresh state under the lock.
        if !state.disabled
            && state.org_admin.unwrap_or(false)
            && roles.iter().any(|role| role == "org-admin")
        {
            let row = sqlx::query_file!("queries/org_admins_enabled_beside.sql", principal_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    format!("failed to count the enabled org-admins beside `{principal_id}`: {e}")
                })?;
            if row.enabled_beside.unwrap_or(0) == 0 {
                // Fail closed: a count of zero (or a NULL that could only
                // be zero) refuses the revocation; nothing was written.
                tx.rollback()
                    .await
                    .map_err(|e| format!("failed to roll back the role revocation: {e}"))?;
                return Ok(GuardedRoleRevoke::RefusedLastAdmin);
            }
        }
        sqlx::query_file!("queries/principal_roles_revoke.sql", principal_id, roles)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("failed to revoke the roles: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("failed to commit the role revocation transaction: {e}"))?;
        Ok(GuardedRoleRevoke::Revoked)
    }

    /// Lists the roles of a principal.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn roles(&self, principal_id: Uuid) -> SharedResult<Vec<String>> {
        let rows = sqlx::query_file!("queries/principal_roles_list.sql", principal_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to list the roles: {e}"))?;
        Ok(rows.into_iter().map(|row| row.role).collect())
    }

    /// Grants scopes to a principal.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails (unknown scope).
    pub async fn grant_scopes(&self, principal_id: Uuid, scopes: &[String]) -> SharedResult<()> {
        if scopes.is_empty() {
            return Ok(());
        }
        sqlx::query_file!("queries/principal_scopes_grant.sql", principal_id, scopes)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to grant the scopes: {e}"))?;
        Ok(())
    }

    /// Revokes scopes from a principal: the granted rows are deleted, and
    /// the deletion takes effect at the very next decision — every
    /// freshness path reads scopes per request, and the delegation-scope
    /// intersection narrows every delegation the principal minted. A
    /// scope the principal does not hold deletes nothing: a replay no-op,
    /// never an error.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails.
    pub async fn revoke_scopes(&self, principal_id: Uuid, scopes: &[String]) -> SharedResult<()> {
        if scopes.is_empty() {
            return Ok(());
        }
        sqlx::query_file!("queries/principal_scopes_revoke.sql", principal_id, scopes)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to revoke the scopes: {e}"))?;
        Ok(())
    }

    /// Lists the granted scopes of a principal, fresh.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn scopes(&self, principal_id: Uuid) -> SharedResult<Vec<String>> {
        let rows = sqlx::query_file!("queries/principal_scopes_list.sql", principal_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to list the scopes: {e}"))?;
        Ok(rows.into_iter().map(|row| row.scope).collect())
    }

    /// Creates an API key row from its hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn create_api_key(
        &self,
        id: Uuid,
        principal_id: Uuid,
        name: &str,
        hash: &str,
    ) -> SharedResult<DateTime<Utc>> {
        let created = sqlx::query_file!("queries/api_key_create.sql", id, principal_id, name, hash)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| format!("failed to store the api key: {e}"))?;
        Ok(created.created_at)
    }

    /// Loads an API key by id.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn api_key(&self, id: Uuid) -> SharedResult<Option<ApiKeyRow>> {
        sqlx::query_file_as!(ApiKeyRow, "queries/api_key_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to load the api key `{id}`: {e}").into())
    }

    /// Records the last use of an API key.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn touch_api_key(&self, id: Uuid) -> SharedResult<()> {
        sqlx::query_file!("queries/api_key_touch.sql", id)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to touch the api key `{id}`: {e}"))?;
        Ok(())
    }

    /// Revokes one API key, first writer wins: the revocation time when this
    /// call revoked it, `None` when it was already revoked — the original
    /// revocation is never moved, so a duplicate call is an idempotent
    /// no-op. The exchange honors the flag from its next attempt.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn revoke_api_key(&self, id: Uuid) -> SharedResult<Option<DateTime<Utc>>> {
        let revoked = sqlx::query_file!("queries/api_key_revoke.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to revoke the api key `{id}`: {e}"))?;
        // A returned row always carries the fresh timestamp (the column was
        // just set); no row means the key was already revoked.
        Ok(revoked.and_then(|row| row.revoked_at))
    }

    /// Records a delegation.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn create_delegation(
        &self,
        id: Uuid,
        agent_id: Uuid,
        delegator_id: Uuid,
        scopes: &[String],
        expires_at: DateTime<Utc>,
    ) -> SharedResult<DateTime<Utc>> {
        let created = sqlx::query_file!(
            "queries/delegation_create.sql",
            id,
            agent_id,
            delegator_id,
            scopes,
            expires_at
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("failed to record the delegation: {e}"))?;
        Ok(created.issued_at)
    }

    /// Revokes one delegation, first writer wins: the revocation time when
    /// this call revoked it, `None` when it was already revoked — the
    /// original revocation is never moved, so a duplicate call is an
    /// idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn revoke_delegation(&self, id: Uuid) -> SharedResult<Option<DateTime<Utc>>> {
        let revoked = sqlx::query_file!("queries/delegation_revoke.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to revoke the delegation `{id}`: {e}"))?;
        // A returned row always carries the fresh timestamp (the column was
        // just set); no row means the delegation was already revoked.
        Ok(revoked.and_then(|row| row.revoked_at))
    }

    /// Loads a delegation with its delegator's kind, for the chain check.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn delegation(&self, id: Uuid) -> SharedResult<Option<DelegationRow>> {
        sqlx::query_file_as!(DelegationRow, "queries/delegation_get.sql", id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to load the delegation `{id}`: {e}").into())
    }

    /// Records a deployment-credential binding first-writer-wins, with the d2
    /// agent API key in the same transaction: `true` when this call created
    /// the binding, `false` on a duplicate deployment id (the caller answers
    /// a conflict — the minted secrets are dropped, never replayed).
    ///
    /// # Errors
    ///
    /// Returns an error when the transaction fails.
    pub async fn create_deployment_credential(
        &self,
        new: &NewDeploymentCredential,
    ) -> SharedResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("failed to open the provisioning transaction: {e}"))?;
        let inserted = sqlx::query_file!(
            "queries/deployment_credential_create.sql",
            new.deployment_id,
            new.owner_id,
            new.shape,
            new.delegation_id,
            new.agent_id,
            new.session_id,
            new.user_public_key,
            &new.publish_subjects,
            &new.subscribe_subjects,
            new.expires_at,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("failed to record the deployment credential: {e}"))?;
        if inserted.is_none() {
            // A duplicate: roll the key back with the binding.
            tx.rollback()
                .await
                .map_err(|e| format!("failed to roll back the duplicate provision: {e}"))?;
            return Ok(false);
        }
        if let Some((key_id, name, hash)) = &new.api_key {
            let agent_id = new
                .agent_id
                .ok_or_else(|| "an agent api key requires the d2 agent id".to_string())?;
            sqlx::query_file!("queries/api_key_create.sql", key_id, agent_id, name, hash)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("failed to store the agent api key: {e}"))?;
        }
        tx.commit()
            .await
            .map_err(|e| format!("failed to commit the provisioning transaction: {e}"))?;
        Ok(true)
    }

    /// Loads one deployment-credential binding.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn deployment_credential(
        &self,
        deployment_id: Uuid,
    ) -> SharedResult<Option<DeploymentCredentialRow>> {
        sqlx::query_file_as!(
            DeploymentCredentialRow,
            "queries/deployment_credential_get.sql",
            deployment_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            format!("failed to load the deployment credential `{deployment_id}`: {e}").into()
        })
    }

    /// Revokes one deployment-credential binding, first writer wins: the
    /// revocation time when this call revoked it, `None` when it was already
    /// revoked — a duplicate call is an idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn revoke_deployment_credential(
        &self,
        deployment_id: Uuid,
    ) -> SharedResult<Option<DateTime<Utc>>> {
        let revoked = sqlx::query_file!("queries/deployment_credential_revoke.sql", deployment_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                format!("failed to revoke the deployment credential `{deployment_id}`: {e}")
            })?;
        Ok(revoked.and_then(|row| row.revoked_at))
    }

    /// Records the fresh JWT exp at renewal; `false` when the binding was
    /// revoked concurrently — the renewal must then fail.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    pub async fn touch_deployment_credential_expiry(
        &self,
        deployment_id: Uuid,
        expires_at: DateTime<Utc>,
    ) -> SharedResult<bool> {
        let touched = sqlx::query_file!(
            "queries/deployment_credential_touch_expiry.sql",
            deployment_id,
            expires_at
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to record the renewal of `{deployment_id}`: {e}"))?;
        Ok(touched.is_some())
    }

    /// Every revoked binding, for the account-JWT rebuild.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn deployment_revocations(&self) -> SharedResult<Vec<DeploymentRevocationRow>> {
        sqlx::query_file_as!(
            DeploymentRevocationRow,
            "queries/deployment_credential_revocations.sql"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("failed to list the deployment revocations: {e}").into())
    }

    /// Loads one delegation as the introspection route surfaces it.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn introspection(
        &self,
        id: Uuid,
    ) -> SharedResult<Option<DelegationIntrospectionRow>> {
        sqlx::query_file_as!(
            DelegationIntrospectionRow,
            "queries/delegation_introspect.sql",
            id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to load the delegation `{id}`: {e}").into())
    }

    /// The delegations that concern a principal (received and granted).
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn delegations_for(
        &self,
        principal_id: Uuid,
    ) -> SharedResult<Vec<DelegationSummaryRow>> {
        sqlx::query_file_as!(
            DelegationSummaryRow,
            "queries/delegations_for_principal.sql",
            principal_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("failed to list the delegations: {e}").into())
    }

    /// Persists one audit event; the durable trail fails closed with the
    /// guard. Idempotent on the event id: duplicate ids (a subscriber echo,
    /// an at-least-once redelivery) are silently already on the trail;
    /// every other store error still fails.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    pub async fn insert_audit(&self, event: &aioverload_iam::AuditEvent) -> SharedResult<()> {
        self.insert_audit_with_outbox(event, None).await
    }

    /// Persists one audit event AND its `iam.v0.audit.*` outbox row in the
    /// same transaction, so a committed audit decision is never lost before
    /// publication.
    ///
    /// # Errors
    ///
    /// Returns an error when the transaction fails.
    pub async fn insert_audit_with_outbox(
        &self,
        event: &aioverload_iam::AuditEvent,
        outbox: Option<&aioverload_events::outbox::OutboxEvent>,
    ) -> SharedResult<()> {
        let context = serde_json::to_value(&event.context)
            .map_err(|e| format!("the audit context cannot be serialized: {e}"))?;
        let mut tx = self.pool.begin().await?;
        sqlx::query_file!(
            "queries/audit_insert.sql",
            event.decision_id,
            event.occurred_at,
            event.kind.to_string(),
            event.action,
            event.resource,
            event.principal_id,
            event.reason,
            event.source,
            context,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("failed to persist the audit event: {e}"))?;
        if let Some(outbox) = outbox {
            crate::outbox::enqueue_in(&mut tx, outbox).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The audit trail with optional filters, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn audit(
        &self,
        kind: Option<&str>,
        principal_id: Option<Uuid>,
        action: Option<&str>,
        since: Option<DateTime<Utc>>,
        limit: i64,
        offset: i64,
    ) -> SharedResult<Vec<AuditRow>> {
        sqlx::query_file_as!(
            AuditRow,
            "queries/audit_list.sql",
            kind,
            principal_id,
            action,
            since,
            limit,
            offset
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("failed to query the audit trail: {e}").into())
    }

    /// The audit retention purge of ADR-0027 §7: one bounded batch of rows
    /// older than the cutoff, oldest first. The trail is a sink, never an
    /// input — no decision path reads it, so the purge never changes a
    /// decision.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails.
    pub async fn purge_audit(&self, cutoff: DateTime<Utc>, batch_size: i64) -> SharedResult<u64> {
        let deleted = sqlx::query_file!("queries/audit_retention_purge.sql", cutoff, batch_size)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to purge the audit trail: {e}"))?;
        Ok(deleted.rows_affected())
    }

    /// Stores the generated Cedar schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the upsert fails.
    pub async fn put_cedar_schema(&self, schema: &serde_json::Value) -> SharedResult<()> {
        sqlx::query_file!("queries/cedar_schema_put.sql", schema)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to store the cedar schema: {e}"))?;
        Ok(())
    }

    /// The stored Cedar schema, when one was generated.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn cedar_schema(&self) -> SharedResult<Option<serde_json::Value>> {
        let row = sqlx::query_file!("queries/cedar_schema_get.sql")
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to load the cedar schema: {e}"))?;
        Ok(row.map(|row| row.schema))
    }

    /// Upserts one Cedar policy (generated or manual).
    ///
    /// # Errors
    ///
    /// Returns an error when the upsert fails.
    pub async fn put_cedar_policy(
        &self,
        id: &str,
        policy_text: &str,
        generated: bool,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/cedar_policy_upsert.sql",
            id,
            policy_text,
            generated
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to store the cedar policy `{id}`: {e}"))?;
        Ok(())
    }

    /// Drops generated policies with no contract behind them.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails.
    pub async fn delete_stale_generated_policies(&self, keep: &[String]) -> SharedResult<()> {
        sqlx::query_file!("queries/cedar_policies_delete_stale_generated.sql", keep)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to drop the stale generated policies: {e}"))?;
        Ok(())
    }

    /// Every enabled Cedar policy, for the hot-reloadable store.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn cedar_policies(&self) -> SharedResult<Vec<CedarPolicyRow>> {
        sqlx::query_file_as!(CedarPolicyRow, "queries/cedar_policies_load.sql")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to load the cedar policies: {e}").into())
    }

    /// The NATS subjects a set of scopes grants, by direction.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn scope_subjects(&self, scopes: &[String]) -> SharedResult<Vec<ScopeSubjectRow>> {
        sqlx::query_file_as!(ScopeSubjectRow, "queries/scope_subjects_for.sql", scopes)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("failed to resolve the scope subjects: {e}").into())
    }

    /// Whether any principal holds the org-admin role yet.
    ///
    /// # Errors
    ///
    /// Returns an error when the query fails.
    pub async fn has_org_admin(&self) -> SharedResult<bool> {
        let row = sqlx::query_file!("queries/has_org_admin.sql")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| format!("failed to check for the org-admin role: {e}"))?;
        Ok(row.has_admin.unwrap_or(false))
    }
}

/// One delegation as the introspection route surfaces it: the parties, the
/// scopes, the whole lifetime.
#[derive(Debug, sqlx::FromRow)]
pub struct DelegationIntrospectionRow {
    /// The delegation id.
    pub id: Uuid,
    /// The agent the delegation was minted for.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The delegation's effective scopes: its grants narrowed to the
    /// delegator's current scopes (F3) — what the delegation grants now.
    /// Nullable only in the driver's describe (a computed expression); an
    /// actual NULL maps to the empty set — grants nothing, fail closed.
    pub scopes: Option<Vec<String>>,
    /// When the delegation was issued.
    pub issued_at: DateTime<Utc>,
    /// When the delegation expires.
    pub expires_at: DateTime<Utc>,
    /// When the delegation was revoked, when it was.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl aioverload_iam::resource::AttributeResolver for Store {
    fn resolve(
        &self,
        kind: &str,
        id: &str,
    ) -> BoxFuture<'_, SharedResult<Option<aioverload_iam::ResourceAttributes>>> {
        // The trait's returned future borrows only this store; the kind and
        // id travel in as owned copies.
        let kind = kind.to_string();
        let id = id.to_string();
        Box::pin(async move {
            match kind.as_str() {
                // A delegation's owners are its two parties: the delegator
                // who minted it and the agent who holds it.
                "Delegation" => {
                    let id: Uuid = id
                        .parse()
                        .map_err(|_| format!("the resource id `{id}` is not a uuid"))?;
                    let Some(row) = self.introspection(id).await? else {
                        return Ok(None);
                    };
                    Ok(Some(aioverload_iam::ResourceAttributes::owned_by([
                        row.delegator_id,
                        row.agent_id,
                    ])))
                }
                // A deployment credential's owner is the verified owner the
                // binding recorded — the caller (d1) or the delegation's
                // delegator (d2) — resolved fresh from the store, never from
                // client input.
                "DeploymentCredential" => {
                    let id: Uuid = id
                        .parse()
                        .map_err(|_| format!("the resource id `{id}` is not a uuid"))?;
                    let Some(row) = self.deployment_credential(id).await? else {
                        return Ok(None);
                    };
                    Ok(Some(aioverload_iam::ResourceAttributes::owned_by([
                        row.owner_id
                    ])))
                }
                // An API key's owner is the principal it belongs to — the
                // intrinsic self-service cut of F1 (the lifecycle hardening
                // round), resolved fresh from the store, never from client
                // input.
                "ApiKey" => {
                    let id: Uuid = id
                        .parse()
                        .map_err(|_| format!("the resource id `{id}` is not a uuid"))?;
                    let Some(row) = self.api_key(id).await? else {
                        return Ok(None);
                    };
                    Ok(Some(aioverload_iam::ResourceAttributes::owned_by([
                        row.principal_id
                    ])))
                }
                other => {
                    Err(format!("no resource attributes are served for kind `{other}`").into())
                }
            }
        })
    }
}

impl PrincipalSource for Store {
    fn load(&self, id: Uuid) -> BoxFuture<'_, SharedResult<Option<PrincipalRecord>>> {
        Box::pin(async move {
            let row = self.principal(id).await?;
            row.map(|row| row.into_record()).transpose()
        })
    }

    fn delegation(&self, id: Uuid) -> BoxFuture<'_, SharedResult<Option<DelegationRecord>>> {
        Box::pin(
            async move {
                let row = self.delegation(id).await?;
                row.map(|row| {
                    let delegator_kind: PrincipalKind =
                        row.delegator_kind.parse().map_err(|e: String| {
                            format!("the stored delegator kind is invalid: {e}")
                        })?;
                    Ok(DelegationRecord {
                        id: row.id,
                        agent_id: row.agent_id,
                        delegator_id: row.delegator_id,
                        delegator_kind,
                        // The effective scopes; a NULL (never a real row)
                        // narrows to the empty set — grants nothing.
                        scopes: row.scopes.unwrap_or_default(),
                        expires_at: row.expires_at,
                        revoked: row.revoked_at.is_some(),
                    })
                })
                .transpose()
            }
            .instrument(tracing::debug_span!("iam.store.delegation", delegation = %id)),
        )
    }
}
