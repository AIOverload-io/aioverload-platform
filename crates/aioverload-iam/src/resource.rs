//! Resource attributes: the ownership vocabulary of the platform.
//!
//! Cedar policies must express owner checks — *the environment owner or an
//! admin* — without iam ever owning the services' data. The design is a
//! **service-side attribute resolver**: the guard composition accepts an
//! async resolver registered by the owning service; at decision time the
//! guard resolves the resource's attributes from the service's own store and
//! feeds them into the Cedar entity for the resource. iam provides the
//! vocabulary and the plumbing; the data stays with its owner.
//!
//! - The vocabulary is deliberately small: the **owners** of a resource — the
//!   principals with intrinsic access to it — and its **members**, the
//!   principals the owning service granted access beside the owners. For an
//!   environment that is its creator; for a delegation, its delegator and
//!   its agent; for a project, its members.
//! - A route's `who.owner` contract term turns into the Cedar clause
//!   `resource.owner.contains(principal.id)` and declares the `owner`
//!   attribute on the resource kind in the generated schema; `who.members`
//!   does the same for `resource.members.contains(principal.id)`.
//! - Fail-closed by construction: attributes come only from the resolver
//!   (never from client input), a missing resolver or a failing resolver is
//!   a deny with an audited reason, and an absent attribute can only deny —
//!   it can never grant.

use uuid::Uuid;

use crate::SharedResult;
use crate::audit::BoxFuture;

/// The attributes of one resource, as the owning service resolves them at
/// decision time. Never built from client input.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResourceAttributes {
    /// The resource owners: the principals with intrinsic access to this
    /// resource. For an environment, its creator; for a delegation, its
    /// delegator and its agent.
    #[serde(default)]
    pub owner: Vec<Uuid>,
    /// The resource members: the principals the owning service granted
    /// access to beside the owners — for a project, its members. The same
    /// resolver vocabulary as `owner`; never derived from client input.
    #[serde(default)]
    pub members: Vec<Uuid>,
}

impl ResourceAttributes {
    /// Attributes naming the given owners.
    #[must_use]
    pub fn owned_by(owner: impl IntoIterator<Item = Uuid>) -> Self {
        ResourceAttributes {
            owner: owner.into_iter().collect(),
            members: Vec::new(),
        }
    }

    /// Empty attributes: the resource exists but nobody owns it and nobody
    /// is its member — owner and members clauses deny, role clauses are
    /// unaffected.
    #[must_use]
    pub fn empty() -> Self {
        ResourceAttributes {
            owner: Vec::new(),
            members: Vec::new(),
        }
    }
}

/// Resolves the attributes of a resource at decision time. Implemented by
/// the service that owns the resource's data; registered once per guard
/// composition. iam never owns the data, only the vocabulary.
///
/// `Ok(None)` means the resource is unknown to the resolver — the guard
/// denies (fail closed). An error means the owning service's data source
/// could not answer — the guard denies with the reason audited.
pub trait AttributeResolver: Send + Sync {
    /// The attributes of one resource of one kind.
    ///
    /// `Ok(None)` when the resource is unknown; an error when the source
    /// cannot answer.
    ///
    /// # Errors
    ///
    /// Returns an error when the owning service's data source fails; the
    /// guard turns it into an audited deny.
    fn resolve(
        &self,
        kind: &str,
        id: &str,
    ) -> BoxFuture<'_, SharedResult<Option<ResourceAttributes>>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_name_their_owners() {
        let owners = [Uuid::now_v7(), Uuid::now_v7()];
        let attributes = ResourceAttributes::owned_by(owners);
        assert_eq!(attributes.owner, owners.to_vec());
        assert!(attributes.members.is_empty());
        assert!(ResourceAttributes::empty().owner.is_empty());
        assert!(ResourceAttributes::empty().members.is_empty());
        // The shape consumers and the audit trail serialize.
        let json = serde_json::to_value(&attributes).expect("serializable");
        assert_eq!(json["owner"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            json["members"].as_array().map(Vec::len),
            Some(0),
            "members serialize beside the owners: {json}"
        );
    }

    #[test]
    fn attributes_deserialize_the_declared_vocabulary() {
        let json = serde_json::json!({ "owner": ["0192b8a4-6c19-7a1a-9f0e-3d1f5f80a3ee"] });
        let attributes: ResourceAttributes =
            serde_json::from_value(json).expect("the vocabulary round-trips");
        assert_eq!(attributes.owner.len(), 1);
        assert!(attributes.members.is_empty());
        // An absent owner list is empty — the deny shape.
        let attributes: ResourceAttributes =
            serde_json::from_value(serde_json::json!({})).expect("owner defaults to empty");
        assert!(attributes.owner.is_empty());
        assert!(attributes.members.is_empty());
    }

    #[test]
    fn attributes_deserialize_the_members_vocabulary() {
        let members = [Uuid::now_v7(), Uuid::now_v7()];
        let attributes: ResourceAttributes = serde_json::from_value(serde_json::json!({
            "members": members.iter().map(Uuid::to_string).collect::<Vec<_>>(),
        }))
        .expect("members deserialize beside the owners");
        assert_eq!(attributes.members, members.to_vec());
        assert!(attributes.owner.is_empty());
        // An absent members list is empty — the deny shape; committed
        // attribute payloads predate the field and keep parsing.
        let attributes: ResourceAttributes = serde_json::from_value(serde_json::json!({
            "owner": ["0192b8a4-6c19-7a1a-9f0e-3d1f5f80a3ee"],
        }))
        .expect("members default to empty");
        assert!(attributes.members.is_empty());
        let json = serde_json::to_value(&attributes).expect("serializable");
        assert_eq!(
            json["members"].as_array().map(Vec::len),
            Some(0),
            "members serialize beside the owners: {json}"
        );
    }
}
