//! Stable replica identity and lease timing shared by the control-plane
//! roles (ADR-0039 §4): launcher run leases and DBOS executor leases both
//! key on this identity so a restarted replica retains its id while two
//! live replicas never share one.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::SharedResult;

/// The single-owner default replica id (matches DBOS's own default).
pub const DEFAULT_REPLICA_ID: &str = "local";
/// Default lease TTL: 30 seconds.
pub const DEFAULT_LEASE_TTL_MS: u64 = 30_000;
/// Default heartbeat interval: 10 seconds (one third of the default TTL).
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 10_000;

/// Stable replica identity and lease/heartbeat intervals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplicaConfig {
    /// Stable replica id (e.g. the pod name or `worker-1`). Defaults to
    /// `local` for a single-owner process; concurrent replicas must be
    /// configured with distinct ids.
    pub id: String,
    /// How long a claimed lease stays valid without a heartbeat, in ms.
    pub lease_ttl_ms: u64,
    /// How often the owner renews its leases (and sweeps expired peers),
    /// in ms. Must be positive and strictly less than `lease_ttl_ms`.
    pub heartbeat_interval_ms: u64,
}

impl Default for ReplicaConfig {
    fn default() -> Self {
        Self {
            id: DEFAULT_REPLICA_ID.to_string(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        }
    }
}

impl ReplicaConfig {
    /// Validates the identity and interval relationship before any store
    /// write or executor launch.
    ///
    /// # Errors
    ///
    /// Returns an error naming the invalid field.
    pub fn validate(&self) -> SharedResult<()> {
        if self.id.trim().is_empty() {
            return Err("replica.id must not be empty".into());
        }
        if self.lease_ttl_ms == 0 {
            return Err("replica.lease_ttl_ms must be greater than zero".into());
        }
        if self.heartbeat_interval_ms == 0 || self.heartbeat_interval_ms >= self.lease_ttl_ms {
            return Err(
                "replica.heartbeat_interval_ms must be positive and less than replica.lease_ttl_ms"
                    .into(),
            );
        }
        Ok(())
    }

    /// The lease TTL as a duration.
    #[must_use]
    pub fn lease_ttl(&self) -> Duration {
        Duration::from_millis(self.lease_ttl_ms)
    }

    /// The heartbeat interval as a duration.
    #[must_use]
    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(self.heartbeat_interval_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_single_owner_and_valid() {
        let config = ReplicaConfig::default();
        assert_eq!(config.id, "local");
        assert!(config.validate().is_ok());
    }

    #[test]
    fn heartbeat_must_be_positive_and_shorter_than_ttl() {
        for bad in [
            ReplicaConfig {
                id: " ".into(),
                ..Default::default()
            },
            ReplicaConfig {
                lease_ttl_ms: 0,
                heartbeat_interval_ms: 0,
                ..Default::default()
            },
            ReplicaConfig {
                lease_ttl_ms: 1_000,
                heartbeat_interval_ms: 1_000,
                ..Default::default()
            },
            ReplicaConfig {
                lease_ttl_ms: 1_000,
                heartbeat_interval_ms: 0,
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?} must be refused");
        }
        let fast = ReplicaConfig {
            id: "worker-1".into(),
            lease_ttl_ms: 600,
            heartbeat_interval_ms: 150,
        };
        assert!(fast.validate().is_ok());
        assert_eq!(fast.lease_ttl(), Duration::from_millis(600));
        assert_eq!(fast.heartbeat_interval(), Duration::from_millis(150));
    }
}
