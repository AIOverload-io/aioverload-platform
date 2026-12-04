//! The Cedar policy store: schema and policies as data, hot-reloadable, deny by
//! default.
//!
//! Authorization rules are never code: the Cedar schema and the policy set are
//! *data*, generated from the route contracts (see the server's policy
//! generator), stored in Postgres, loaded into this store and hot-swappable
//! without a release. A snapshot is immutable; [`PolicyStore::snapshot`] hands
//! out an `Arc` to it so concurrent requests evaluate against a stable set
//! while a reload builds the next one.
//!
//! Two properties hold at every instant:
//!
//! - **deny by default**: a fresh store carries an empty snapshot; until a
//!   first successful reload, every evaluation denies. Cedar itself denies
//!   unless a policy permits.
//! - **last good set**: a reload that fails to parse keeps the previous
//!   snapshot in place and surfaces the error — the store never falls back to
//!   a permissive state.

use std::sync::Arc;
use std::sync::RwLock;

use aioverload_shared::tracing;
use cedar_policy::{Policy, PolicyId, PolicySet, Schema};

use crate::SharedResult;

/// One stored Cedar policy: its stable id and its source text. Policies are
/// data — generated from route contracts or written by hand — and this is the
/// unit they travel in, from the store to the policy set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyText {
    /// The stable id of the policy, e.g. `iam.principal.list`; it names the
    /// policy in diagnostics and in the audit trail.
    pub id: String,
    /// The Cedar source of the policy.
    pub cedar: String,
}

/// An immutable, consistent pair of Cedar schema and policies, plus the
/// generation it was loaded at.
#[derive(Debug)]
pub struct PolicySnapshot {
    schema: Option<Schema>,
    policies: PolicySet,
    generation: u64,
}

impl PolicySnapshot {
    /// The Cedar schema of this generation, when one was loaded.
    #[must_use]
    pub fn schema(&self) -> Option<&Schema> {
        self.schema.as_ref()
    }

    /// The Cedar policy set of this generation.
    #[must_use]
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }

    /// The reload generation this snapshot was built at; `0` is the initial
    /// empty store.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// How many policies this generation carries.
    #[must_use]
    pub fn policy_count(&self) -> usize {
        self.policies.policies().count()
    }
}

/// The hot-reloadable store of the Cedar schema and policies.
#[derive(Debug)]
pub struct PolicyStore {
    snapshot: RwLock<Arc<PolicySnapshot>>,
    generation: std::sync::atomic::AtomicU64,
}

impl PolicyStore {
    /// A store with an empty snapshot: no schema, no policies — every request
    /// denies until the first successful reload.
    #[must_use]
    pub fn new() -> Self {
        PolicyStore {
            snapshot: RwLock::new(Arc::new(PolicySnapshot {
                schema: None,
                policies: PolicySet::new(),
                generation: 0,
            })),
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Builds the next snapshot from a Cedar schema (JSON, as generated from
    /// the route contracts) and the policy texts, and swaps it in only when
    /// everything parses.
    ///
    /// # Errors
    ///
    /// Returns an error when the schema or a policy fails to parse; the store
    /// then keeps serving the previous snapshot.
    pub fn reload(
        &self,
        schema_json: &serde_json::Value,
        policies: &[PolicyText],
    ) -> SharedResult<()> {
        let _span = tracing::info_span!("iam.policy.reload").entered();
        let schema = Schema::from_json_value(schema_json.clone())
            .map_err(|e| format!("the generated Cedar schema is invalid: {e}"))?;
        let mut set = PolicySet::new();
        for policy in policies {
            let id = PolicyId::new(policy.id.as_str());
            let parsed = Policy::parse(Some(id), &policy.cedar)
                .map_err(|e| format!("the stored Cedar policy `{}` is invalid: {e}", policy.id))?;
            set.add(parsed)
                .map_err(|e| format!("the stored Cedar policy `{}` conflicts: {e}", policy.id))?;
        }
        // The generation advances only on success, so callers can rely on it
        // naming the live snapshot.
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        tracing::debug!(
            generation,
            policies = set.policies().count(),
            "cedar snapshot built"
        );
        let next = Arc::new(PolicySnapshot {
            schema: Some(schema),
            policies: set,
            generation,
        });
        {
            let mut current = self
                .snapshot
                .write()
                .map_err(|_| "the policy store is poisoned".to_string())?;
            *current = next;
        }
        tracing::info!(generation, "cedar policies reloaded");
        Ok(())
    }

    /// The current snapshot; cheap (an `Arc` clone) and consistent per request.
    #[must_use]
    pub fn snapshot(&self) -> Arc<PolicySnapshot> {
        self.snapshot
            .read()
            .map(|snapshot| Arc::clone(&snapshot))
            .unwrap_or_else(|_| {
                // A poisoned lock means the writer panicked mid-swap; the
                // store refuses to serve anything but the deny-by-default
                // posture rather than guess a snapshot.
                Arc::new(PolicySnapshot {
                    schema: None,
                    policies: PolicySet::new(),
                    generation: 0,
                })
            })
    }
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal schema + policy pair with the shape the generator produces.
    fn fixture() -> (serde_json::Value, Vec<PolicyText>) {
        let schema = serde_json::json!({
            "Test": {
                "entityTypes": {
                    "Human": {
                        "shape": {
                            "type": "Record",
                            "attributes": {
                                "id": { "type": "String" },
                                "roles": { "type": "Set", "element": { "type": "String" } }
                            }
                        }
                    },
                    "Widget": { "shape": { "type": "Record", "attributes": { "id": { "type": "String" } } } }
                },
                "actions": {
                    "widget.view": {
                        "appliesTo": {
                            "principalTypes": ["Human"],
                            "resourceTypes": ["Widget"],
                            "context": { "type": "Record", "attributes": {} }
                        }
                    }
                }
            }
        });
        let policies = vec![PolicyText {
            id: "widget-viewer".to_string(),
            cedar: r#"
                permit(
                    principal is Test::Human,
                    action == Test::Action::"widget.view",
                    resource is Test::Widget
                )
                when { principal.roles.contains("viewer") };
            "#
            .to_string(),
        }];
        (schema, policies)
    }

    #[test]
    fn a_fresh_store_denies_everything() -> SharedResult<()> {
        let store = PolicyStore::new();
        let snapshot = store.snapshot();
        assert_eq!(snapshot.generation(), 0);
        assert_eq!(snapshot.policy_count(), 0);
        assert!(snapshot.schema().is_none());
        Ok(())
    }

    #[test]
    fn reload_swaps_in_the_new_generation() -> SharedResult<()> {
        let store = PolicyStore::new();
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        let snapshot = store.snapshot();
        assert_eq!(snapshot.generation(), 1);
        assert_eq!(snapshot.policy_count(), 1);
        assert!(snapshot.schema().is_some());
        Ok(())
    }

    #[test]
    fn a_failed_reload_keeps_the_last_good_snapshot() -> SharedResult<()> {
        let store = PolicyStore::new();
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;

        let broken = store
            .reload(
                &schema,
                &[PolicyText {
                    id: "broken".to_string(),
                    cedar: "this is not cedar;".to_string(),
                }],
            )
            .expect_err("a broken policy must fail the reload");
        assert!(
            broken.to_string().contains("invalid"),
            "error should say the policy is invalid: {broken}"
        );
        let snapshot = store.snapshot();
        assert_eq!(
            snapshot.generation(),
            1,
            "the generation only advances on success"
        );
        assert_eq!(snapshot.policy_count(), 1, "the last good set stays loaded");
        Ok(())
    }

    #[test]
    fn generations_advance_only_on_success() -> SharedResult<()> {
        let store = PolicyStore::new();
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        assert!(
            store
                .reload(&serde_json::json!({"broken": {}}), &policies)
                .is_err()
        );
        store.reload(&schema, &[])?;
        let snapshot = store.snapshot();
        assert_eq!(snapshot.generation(), 2, "two successful reloads");
        assert_eq!(snapshot.policy_count(), 0, "the second reload emptied it");
        Ok(())
    }
}
