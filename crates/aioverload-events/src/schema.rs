//! The contracts between producers and consumers: JSON Schemas, generated, committed,
//! diffed in CI.
//!
//! Events are contracts: producers publish a payload shape, consumers parse it, and
//! neither may drift. The shape is defined once, by the Rust types
//! ([`crate::events::EventEnvelope`] and the [`crate::lifecycle`] payloads), and this
//! module generates one JSON Schema (via schemars) for
//!
//! - the envelope, with its payload treated as opaque JSON
//!   (`contracts/schemas/envelope.schema.json`),
//! - the command reply, with its outcome treated as opaque JSON
//!   (`contracts/schemas/command.reply.schema.json`),
//! - the generic action wire's command and outcome payloads
//!   (`contracts/schemas/action.command.schema.json`,
//!   `contracts/schemas/action.outcome.schema.json`),
//! - the change-set artifact payload of ADR-0026 §3
//!   (`contracts/schemas/change-set.schema.json`), and
//! - every lifecycle event payload, named after its subject
//!   (`contracts/schemas/sandbox.v0.env.created.schema.json`, ...).
//!
//! The generated files are committed, and `tests/schemas.rs` is the gate: it
//! regenerates the schemas and fails on drift, with a clear message. A **breaking**
//! payload change must not edit the committed schema of a subject in place; it must
//! land as a new version segment of that subject (`v1` next to `v0`) so the old
//! contract keeps serving existing consumers.
//!
//! Regenerate after an intentional change with:
//!
//! ```text
//! UPDATE_SCHEMAS=1 cargo test --test schemas
//! ```

use std::path::Path;

use serde_json::Value;

use crate::SharedResult;
use crate::events::EventEnvelope;
use crate::lifecycle;

/// Where the committed contracts live, relative to the crate root.
pub const CONTRACTS_DIR: &str = "contracts/schemas";

/// One generated contract: the schema file name and its pretty-printed JSON Schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventContract {
    /// Schema file name, e.g. `sandbox.v0.env.created.schema.json`.
    pub file_name: String,
    /// The pretty-printed JSON Schema of the type.
    pub schema_json: String,
}

/// The contract of the envelope itself: every field but the payload, which appears as
/// opaque JSON because its shape is the payload contract of each event.
///
/// # Errors
///
/// Returns an error if the schema cannot be serialized (cannot happen with JSON
/// schemas, but the boundary stays honest).
pub fn envelope_contract() -> SharedResult<EventContract> {
    let schema = schemars::schema_for!(EventEnvelope<Value>);
    Ok(EventContract {
        file_name: "envelope.schema.json".to_owned(),
        schema_json: render(&schema)?,
    })
}

/// The contracts of every lifecycle event payload, in registry order, named after
/// their subjects.
///
/// # Errors
///
/// Returns an error if a registry entry is malformed or a schema cannot be serialized.
pub fn lifecycle_contracts() -> SharedResult<Vec<EventContract>> {
    lifecycle::events()
        .iter()
        .map(|spec| {
            Ok(EventContract {
                file_name: format!("{}.schema.json", spec.subject),
                schema_json: render(&(spec.schema)())?,
            })
        })
        .collect()
}

/// The contract of the command reply: the correlated response every guarded
/// command answers on its `_INBOX` reply subject, with the outcome treated
/// as opaque JSON (its shape is the response contract of each command).
///
/// # Errors
///
/// Returns an error if the schema cannot be serialized (cannot happen with
/// JSON schemas, but the boundary stays honest).
pub fn command_reply_contract() -> SharedResult<EventContract> {
    let schema = schemars::schema_for!(crate::command::CommandReply<Value>);
    Ok(EventContract {
        file_name: "command.reply.schema.json".to_owned(),
        schema_json: render(&schema)?,
    })
}

/// The contracts of the generic action wire (ADR-0023 §4): the invoke
/// command payload and the completed outcome payload every connector
/// consumes and produces, named after the wire rather than one subject —
/// the connector and step-execution segments vary, the payload contract
/// does not.
///
/// # Errors
///
/// Returns an error if a schema cannot be serialized (cannot happen with
/// JSON schemas, but the boundary stays honest).
pub fn action_contracts() -> SharedResult<Vec<EventContract>> {
    Ok(vec![
        EventContract {
            file_name: "action.command.schema.json".to_owned(),
            schema_json: render(&schemars::schema_for!(crate::action::ActionCommand))?,
        },
        EventContract {
            file_name: "action.outcome.schema.json".to_owned(),
            schema_json: render(&schemars::schema_for!(crate::action::EffectOutcome))?,
        },
    ])
}

/// The contract of the change-set artifact payload (ADR-0026 §3): the
/// provider-neutral hand-off the launcher uploads and a connector
/// publishes. It rides the object store, never a subject, so it is named
/// after the artifact rather than a subject.
///
/// # Errors
///
/// Returns an error if the schema cannot be serialized (cannot happen with
/// JSON schemas, but the boundary stays honest).
pub fn change_set_contract() -> SharedResult<EventContract> {
    let schema = schemars::schema_for!(crate::action::ChangeSet);
    Ok(EventContract {
        file_name: "change-set.schema.json".to_owned(),
        schema_json: render(&schema)?,
    })
}

/// All the event contracts of the crate: the envelope first, then the
/// command reply, then the action wire, then the change-set, then the
/// lifecycle events in registry order. This is exactly the set of files
/// that must be committed under [`CONTRACTS_DIR`].
///
/// # Errors
///
/// Same as [`envelope_contract`], [`command_reply_contract`],
/// [`action_contracts`], [`change_set_contract`] and [`lifecycle_contracts`].
pub fn contracts() -> SharedResult<Vec<EventContract>> {
    let mut all = vec![envelope_contract()?, command_reply_contract()?];
    all.extend(action_contracts()?);
    all.push(change_set_contract()?);
    all.extend(lifecycle_contracts()?);
    Ok(all)
}

/// Writes every contract into `dir` (created if missing), returning the number of
/// files written.
///
/// # Errors
///
/// Returns an error when the directory cannot be created or a file cannot be written.
pub fn write_contracts(dir: impl AsRef<Path>) -> SharedResult<usize> {
    let dir = dir.as_ref();
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create `{}`: {e}", dir.display()))?;
    let contracts = contracts()?;
    for contract in &contracts {
        let path = dir.join(&contract.file_name);
        std::fs::write(&path, &contract.schema_json)
            .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    }
    Ok(contracts.len())
}

/// Renders a schema as deterministic, pretty-printed JSON.
fn render(schema: &schemars::Schema) -> SharedResult<String> {
    Ok(serde_json::to_string_pretty(schema)
        .map_err(|e| format!("failed to serialize the schema: {e}"))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contracts_cover_the_envelope_and_every_lifecycle_event() -> SharedResult<()> {
        let contracts = contracts()?;
        let names: Vec<&str> = contracts
            .iter()
            .map(|contract| contract.file_name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "envelope.schema.json",
                "command.reply.schema.json",
                "action.command.schema.json",
                "action.outcome.schema.json",
                "change-set.schema.json",
                "sandbox.v0.env.created.schema.json",
                "sandbox.v0.env.ready.schema.json",
                "sandbox.v0.env.destroyed.schema.json",
                "agent.v0.launched.schema.json",
                "session.v0.started.schema.json",
                "run.v0.completed.schema.json",
            ]
        );
        for contract in &contracts {
            let value: Value = serde_json::from_str(&contract.schema_json)?;
            assert!(
                value.get("$schema").is_some(),
                "{} misses $schema",
                contract.file_name
            );
        }
        Ok(())
    }

    #[test]
    fn generation_is_deterministic() -> SharedResult<()> {
        assert_eq!(envelope_contract()?, envelope_contract()?);
        let first = lifecycle_contracts()?;
        let second = lifecycle_contracts()?;
        assert_eq!(first, second);
        Ok(())
    }
}
