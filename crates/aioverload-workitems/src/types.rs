//! The work-item type catalog and the hierarchy invariants (ADR-0025 §2).
//! The catalog is data (the `work_item_types` table, seeded with `epic` and
//! `story`); the invariants are enforced here, in one transaction at
//! create/edit/re-parent: the parent exists and its type equals
//! `allowed_parent`; epics never have a parent; stories are never parents;
//! self-parenting is rejected; depth ≤ 2 by construction, so cycles are
//! structurally impossible.

use crate::contracts::WorkItemType;

/// Why a hierarchy operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HierarchyError {
    /// The type is unknown.
    UnknownType(String),
    /// A root-only type was given a parent.
    ParentNotAllowed(String),
    /// The parent is required but missing.
    ParentRequired(String),
    /// The parent does not exist.
    ParentMissing,
    /// The parent's type is not the allowed parent type.
    WrongParentType { expected: String, found: String },
    /// An item cannot be its own parent.
    SelfParent,
}

impl std::fmt::Display for HierarchyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HierarchyError::UnknownType(t) => write!(f, "unknown work-item type `{t}`"),
            HierarchyError::ParentNotAllowed(t) => {
                write!(f, "a `{t}` is root-only and may not have a parent")
            }
            HierarchyError::ParentRequired(t) => {
                write!(f, "a `{t}` requires a parent of its allowed type")
            }
            HierarchyError::ParentMissing => write!(f, "the parent item does not exist"),
            HierarchyError::WrongParentType { expected, found } => {
                write!(f, "the parent must be a `{expected}`, not a `{found}`")
            }
            HierarchyError::SelfParent => write!(f, "an item cannot be its own parent"),
        }
    }
}

impl std::error::Error for HierarchyError {}

/// Validates the placement of an item of type `type_name` under
/// `parent_type` (the type of the parent item, `None` when root).
///
/// # Errors
///
/// Returns the first invariant violation.
pub fn validate_placement(
    catalog: &[WorkItemType],
    type_name: &str,
    parent_type: Option<&str>,
    self_parent: bool,
) -> Result<(), HierarchyError> {
    let type_entry = catalog
        .iter()
        .find(|entry| entry.name == type_name)
        .ok_or_else(|| HierarchyError::UnknownType(type_name.to_string()))?;
    if self_parent {
        return Err(HierarchyError::SelfParent);
    }
    match (&type_entry.allowed_parent, parent_type) {
        // root-only type with a parent
        (None, Some(_)) => Err(HierarchyError::ParentNotAllowed(type_name.to_string())),
        // parent-required type without a parent
        (Some(_), None) => Err(HierarchyError::ParentRequired(type_name.to_string())),
        // the parent's type must equal allowed_parent; since nothing allows
        // a `story` parent, stories are never parents and depth ≤ 2 holds by
        // construction (a cycle is structurally impossible)
        (Some(allowed), Some(found)) if allowed != found => Err(HierarchyError::WrongParentType {
            expected: allowed.clone(),
            found: found.to_string(),
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Vec<WorkItemType> {
        vec![
            WorkItemType {
                name: "epic".to_string(),
                allowed_parent: None,
            },
            WorkItemType {
                name: "story".to_string(),
                allowed_parent: Some("epic".to_string()),
            },
        ]
    }

    #[test]
    fn epic_is_root_only() {
        assert!(validate_placement(&catalog(), "epic", None, false).is_ok());
        assert_eq!(
            validate_placement(&catalog(), "epic", Some("epic"), false),
            Err(HierarchyError::ParentNotAllowed("epic".to_string()))
        );
    }

    #[test]
    fn story_requires_an_epic_parent() {
        assert_eq!(
            validate_placement(&catalog(), "story", None, false),
            Err(HierarchyError::ParentRequired("story".to_string()))
        );
        assert!(validate_placement(&catalog(), "story", Some("epic"), false).is_ok());
        assert_eq!(
            validate_placement(&catalog(), "story", Some("story"), false),
            Err(HierarchyError::WrongParentType {
                expected: "epic".to_string(),
                found: "story".to_string(),
            })
        );
    }

    #[test]
    fn self_parent_and_unknown_type_are_rejected() {
        assert_eq!(
            validate_placement(&catalog(), "story", Some("epic"), true),
            Err(HierarchyError::SelfParent)
        );
        assert_eq!(
            validate_placement(&catalog(), "task", None, false),
            Err(HierarchyError::UnknownType("task".to_string()))
        );
    }
}
