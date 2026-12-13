//! Environment lifecycle events on the event backbone (ADR-0013, ADR-0039 §4).
//!
//! Every environment emits the canonical lifecycle events of the platform —
//! `env.created`, `env.ready`, `env.destroyed` — on the versioned subjects
//! `sandbox.v0.env.*`, in the shared envelope. The events commit as
//! transactional outbox rows in the **same** Postgres transaction as the
//! environment's creation (`Store::complete_create`) or destroy
//! (`Store::complete_destroy`), and the worker's
//! [`aioverload_events::outbox::OutboxRelay`] delivers them to JetStream
//! at-least-once under deterministic per-environment event ids.

use std::collections::BTreeMap;

use aioverload_events::SharedResult;
use aioverload_events::lifecycle;
use aioverload_events::outbox::OutboxEvent;
use uuid::Uuid;

use crate::orchestrator::EnvRecord;

/// Namespace for deterministic sandbox lifecycle event ids (UUIDv5).
const NS_SANDBOX_EVENT: Uuid = Uuid::from_u128(0x708192a3_b4c5_40a1_b2c3_d4e5f6071829);

/// The deterministic `sandbox.v0.env.created` event id of one environment.
#[must_use]
pub fn created_event_id(env_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_SANDBOX_EVENT, format!("{env_id}/created").as_bytes())
}

/// The deterministic `sandbox.v0.env.ready` event id of one environment.
#[must_use]
pub fn ready_event_id(env_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_SANDBOX_EVENT, format!("{env_id}/ready").as_bytes())
}

/// The deterministic `sandbox.v0.env.destroyed` event id of one environment.
#[must_use]
pub fn destroyed_event_id(env_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_SANDBOX_EVENT, format!("{env_id}/destroyed").as_bytes())
}

/// Builds the `sandbox.v0.env.created` outbox event.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn created_event(env: &EnvRecord) -> SharedResult<OutboxEvent> {
    let payload = lifecycle::EnvCreated {
        env_id: env.env_id,
        name: env.name.clone(),
        image: env
            .toolsets
            .first()
            .map(|toolset| toolset.image.clone())
            .unwrap_or_default(),
        metadata: env_metadata(env),
    };
    OutboxEvent::new(
        Some(created_event_id(env.env_id)),
        lifecycle::ENV_CREATED.subject()?,
        crate::bootstrap::SERVICE,
        &payload,
    )
}

/// Builds the `sandbox.v0.env.ready` outbox event.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn ready_event(env: &EnvRecord) -> SharedResult<OutboxEvent> {
    let payload = lifecycle::EnvReady {
        env_id: env.env_id,
        services: env
            .services
            .iter()
            .map(|service| service.service.clone())
            .collect(),
        metadata: env_metadata(env),
    };
    OutboxEvent::new(
        Some(ready_event_id(env.env_id)),
        lifecycle::ENV_READY.subject()?,
        crate::bootstrap::SERVICE,
        &payload,
    )
}

/// Builds the `sandbox.v0.env.destroyed` outbox event.
///
/// # Errors
///
/// Returns an error when the payload does not serialize.
pub fn destroyed_event(env_id: Uuid, reason: &str) -> SharedResult<OutboxEvent> {
    let payload = lifecycle::EnvDestroyed {
        env_id,
        reason: Some(reason.to_string()),
        metadata: BTreeMap::new(),
    };
    OutboxEvent::new(
        Some(destroyed_event_id(env_id)),
        lifecycle::ENV_DESTROYED.subject()?,
        crate::bootstrap::SERVICE,
        &payload,
    )
}

/// The environment metadata every lifecycle payload carries — non-secret
/// coordinates only, never toolset env or bridge specs.
fn env_metadata(env: &EnvRecord) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("name".into(), env.name.clone());
    metadata.insert("owner".into(), env.owner.clone());
    metadata.insert("network".into(), env.network.name.clone());
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchestrator::NetworkInfo;

    fn env() -> EnvRecord {
        EnvRecord {
            env_id: Uuid::now_v7(),
            name: "demo".into(),
            owner: "launcher".into(),
            created_at: chrono::Utc::now(),
            status: crate::orchestrator::EnvStatus::Ready,
            network: NetworkInfo {
                name: "aioverload-net-00000000".into(),
                internal: true,
            },
            workspace_volume: "aioverload-ws-00000000".into(),
            primary_container: "aioverload-demo-00000000-toolset-node".into(),
            toolsets: vec![],
            services: vec![],
        }
    }

    #[test]
    fn lifecycle_outbox_events_compose_without_secrets() -> SharedResult<()> {
        let record = env();
        let created = created_event(&record)?;
        assert_eq!(created.subject.to_string(), "sandbox.v0.env.created");
        assert_eq!(created.id, created_event_id(record.env_id));
        let ready = ready_event(&record)?;
        assert_eq!(ready.subject.to_string(), "sandbox.v0.env.ready");
        assert_eq!(ready.id, ready_event_id(record.env_id));
        let destroyed = destroyed_event(record.env_id, "destroyed by the API")?;
        assert_eq!(destroyed.subject.to_string(), "sandbox.v0.env.destroyed");
        assert_eq!(destroyed.id, destroyed_event_id(record.env_id));
        Ok(())
    }

    #[test]
    fn metadata_carries_name_owner_and_network() {
        let record = env();
        let metadata = env_metadata(&record);
        assert_eq!(metadata.get("name").map(String::as_str), Some("demo"));
        assert_eq!(metadata.get("owner").map(String::as_str), Some("launcher"));
        assert_eq!(
            metadata.get("network").map(String::as_str),
            Some("aioverload-net-00000000")
        );
    }
}
