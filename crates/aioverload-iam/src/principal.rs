//! Principals: the three identity kinds and the on-behalf-of delegation chain.
//!
//! Every actor in the platform is a principal of one of three kinds —
//! [`PrincipalKind::Human`], [`PrincipalKind::Machine`], [`PrincipalKind::Agent`].
//! Agents never hold authority of their own: they act on behalf of another
//! principal (human or machine) with a *strictly smaller* delegated subset of
//! that principal's scopes, and the chain of that delegation travels with them.
//!
//! The authority of a principal is two data sets, both hot data:
//!
//! - `roles`: coarse administrative hats (`org-admin`, ...), consumed by the
//!   generated Cedar policies;
//! - `scopes`: fine-grained capabilities (`events.sandbox`, ...), the units a
//!   delegation mints subsets of and NATS credentials derive subjects from.
//!
//! [`validate_delegation_scopes`] is the single enforcement point of the
//! strictly-smaller rule: a delegation must ask for at least one scope, every
//! requested scope must be held by the delegator, and the requested set must be
//! a proper subset of the delegator's — equal sets are rejected, as the ADR
//! demands an agent never holds exactly its delegator's authority.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SharedResult;

/// The three identity kinds of the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A person: signs in with a password, holds roles and scopes.
    Human,
    /// A service: authenticates with an API key, holds roles and scopes.
    Machine,
    /// An AI agent: acts on behalf of a principal with a strictly smaller
    /// delegated subset of that principal's scopes.
    Agent,
}

impl PrincipalKind {
    /// The Cedar entity type name of the kind, e.g. `Human` for
    /// `AiOverload::Human::"<uuid>"`.
    #[must_use]
    pub fn entity_type(self) -> &'static str {
        match self {
            PrincipalKind::Human => "Human",
            PrincipalKind::Machine => "Machine",
            PrincipalKind::Agent => "Agent",
        }
    }

    /// Whether this kind acts on behalf of another principal.
    #[must_use]
    pub fn is_agent(self) -> bool {
        self == PrincipalKind::Agent
    }
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrincipalKind::Human => f.write_str("human"),
            PrincipalKind::Machine => f.write_str("machine"),
            PrincipalKind::Agent => f.write_str("agent"),
        }
    }
}

impl FromStr for PrincipalKind {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "human" => Ok(PrincipalKind::Human),
            "machine" => Ok(PrincipalKind::Machine),
            "agent" => Ok(PrincipalKind::Agent),
            other => Err(format!(
                "unknown principal kind `{other}`: expected human, machine or agent"
            )),
        }
    }
}

/// The on-behalf-of actor of a delegation chain: who an agent acts for.
///
/// Carried in the token's `act` claim and in the authorization context, so the
/// "with whom" of every decision is answerable from the audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// The delegator: the principal whose authority the agent exercises.
    pub id: Uuid,
    /// The kind of the delegator.
    pub kind: PrincipalKind,
    /// The delegation that granted this authority, when the chain crosses a
    /// delegation boundary.
    pub delegation_id: Option<Uuid>,
}

/// A principal as the authorizer sees it: who it is, what it holds, and the
/// on-behalf-of actor when it is an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Unique id of the principal.
    pub id: Uuid,
    /// The identity kind.
    pub kind: PrincipalKind,
    /// Unique human-readable name (login name for humans, service name for
    /// machines, agent name for agents).
    pub name: String,
    /// Administrative roles held, fresh from the store at decision time.
    pub roles: BTreeSet<String>,
    /// Scopes held; for agents, the scopes of their active delegation.
    pub scopes: BTreeSet<String>,
    /// The on-behalf-of actor, set for agents only.
    pub on_behalf_of: Option<Actor>,
    /// Whether the principal was administratively disabled; disabled means
    /// every request is denied.
    pub disabled: bool,
}

impl Principal {
    /// A bare principal with no roles, no scopes, no delegator: useful for
    /// tests and as the base before enrichment.
    #[must_use]
    pub fn new(id: Uuid, kind: PrincipalKind, name: impl Into<String>) -> Self {
        Principal {
            id,
            kind,
            name: name.into(),
            roles: BTreeSet::new(),
            scopes: BTreeSet::new(),
            on_behalf_of: None,
            disabled: false,
        }
    }

    /// The Cedar entity type name of this principal, e.g. `Human`.
    #[must_use]
    pub fn entity_type(&self) -> &'static str {
        self.kind.entity_type()
    }
}

/// Enforces the strictly-smaller delegation rule.
///
/// A delegation must mint at least one scope, every requested scope must be
/// held by the delegator, and the requested set must be strictly smaller than
/// the delegator's set — an agent never ends up holding exactly the authority
/// it was delegated from.
///
/// # Errors
///
/// Returns an error naming the first broken rule: an empty request, a scope
/// the delegator does not hold, or a request that is not a proper subset.
pub fn validate_delegation_scopes(
    delegator: &BTreeSet<String>,
    requested: &BTreeSet<String>,
) -> SharedResult<()> {
    if requested.is_empty() {
        return Err("a delegation must grant at least one scope".into());
    }
    for scope in requested {
        if !delegator.contains(scope) {
            return Err(format!(
                "scope `{scope}` is not held by the delegator; a delegation may only grant a subset"
            )
            .into());
        }
    }
    if requested.len() >= delegator.len() {
        return Err(
            "a delegation must be a strictly smaller subset of the delegator's scopes; grant fewer scopes or add scopes to the delegator first"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn kinds_roundtrip_through_strings() -> SharedResult<()> {
        for kind in [
            PrincipalKind::Human,
            PrincipalKind::Machine,
            PrincipalKind::Agent,
        ] {
            assert_eq!(PrincipalKind::from_str(&kind.to_string())?, kind);
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                format!("\"{kind}\""),
                "wire format is snake_case"
            );
        }
        assert!(PrincipalKind::from_str("robot").is_err());
        Ok(())
    }

    #[test]
    fn entity_types_are_stable_cedar_names() {
        assert_eq!(PrincipalKind::Human.entity_type(), "Human");
        assert_eq!(PrincipalKind::Machine.entity_type(), "Machine");
        assert_eq!(PrincipalKind::Agent.entity_type(), "Agent");
        assert!(PrincipalKind::Agent.is_agent());
        assert!(!PrincipalKind::Human.is_agent());
    }

    #[test]
    fn proper_subset_is_accepted() -> SharedResult<()> {
        validate_delegation_scopes(
            &scopes(&["events.a", "events.b", "events.c"]),
            &scopes(&["events.b"]),
        )?;
        validate_delegation_scopes(&scopes(&["events.a", "events.b"]), &scopes(&["events.a"]))?;
        Ok(())
    }

    #[test]
    fn empty_delegation_is_rejected() {
        let err = validate_delegation_scopes(&scopes(&["events.a"]), &BTreeSet::new())
            .expect_err("empty delegation must be rejected");
        assert!(
            err.to_string().contains("at least one scope"),
            "error should say why: {err}"
        );
    }

    #[test]
    fn scopes_not_held_are_rejected() {
        let err =
            validate_delegation_scopes(&scopes(&["events.a"]), &scopes(&["events.a", "events.z"]))
                .expect_err("unknown scopes must be rejected");
        assert!(
            err.to_string().contains("events.z"),
            "error should name the scope: {err}"
        );
    }

    #[test]
    fn equal_set_is_rejected_as_not_strictly_smaller() {
        let err = validate_delegation_scopes(
            &scopes(&["events.a", "events.b"]),
            &scopes(&["events.b", "events.a"]),
        )
        .expect_err("an equal set is not strictly smaller");
        assert!(
            err.to_string().contains("strictly smaller"),
            "error should say why: {err}"
        );
    }

    #[test]
    fn single_scope_delegator_cannot_delegate() {
        // the only proper subset of one scope is the empty set, which is rejected
        let delegator = scopes(&["events.a"]);
        for requested in [BTreeSet::new(), scopes(&["events.a"])] {
            assert!(
                validate_delegation_scopes(&delegator, &requested).is_err(),
                "a single-scope delegator cannot delegate anything"
            );
        }
    }

    #[test]
    fn actor_serializes_snake_case() {
        let actor = Actor {
            id: Uuid::now_v7(),
            kind: PrincipalKind::Human,
            delegation_id: None,
        };
        let json = serde_json::to_string(&actor).unwrap();
        assert!(json.contains("\"kind\":\"human\""));
        assert!(json.contains("\"delegation_id\":null"));
    }
}
