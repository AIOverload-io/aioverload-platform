//! The contract gate between producers and consumers.
//!
//! Regenerates the event JSON Schemas from the Rust types and compares them with the
//! files committed under `contracts/schemas/`. Drift fails the build: a producer that
//! changes a payload without regenerating, or a schema edited by hand, cannot pass CI.
//!
//! The comparison is semantic, not byte-level: object key order is not part of the
//! contract. `serde_json`'s `preserve_order` feature — enabled transitively by some
//! dependency trees (e.g. cedar-policy, pulled by a dev-dependency) — changes the byte
//! order of the generated keys without changing the schema, and the gate must not
//! depend on the dependency graph's feature unification.
//!
//! After an intentional change, regenerate and commit:
//!
//! ```text
//! UPDATE_SCHEMAS=1 cargo test --test schemas
//! ```
//!
//! A breaking payload change must not edit an existing subject's contract in place: it
//! must land as a new version segment of that subject (`v1` next to `v0`).

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use aioverload_events::schema;
use serde_json::Value;

/// The committed contracts directory of this checkout.
fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(schema::CONTRACTS_DIR)
}

/// The one-line workflow to fix drift, printed with every failure.
const REGENERATE_HINT: &str =
    "regenerate with `UPDATE_SCHEMAS=1 cargo test --test schemas` and commit the result";

/// Parses a contract rendering and sorts every object's keys recursively, so two
/// renderings of the same schema compare equal whatever map ordering the active
/// feature set produced.
fn canonical(json: &str) -> Value {
    let mut value: Value = serde_json::from_str(json).expect("a generated contract is valid JSON");
    sort_keys(&mut value);
    value
}

/// Sorts every object's keys recursively.
fn sort_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let sorted: std::collections::BTreeMap<String, Value> =
                std::mem::take(map).into_iter().collect();
            for (key, mut nested) in sorted {
                sort_keys(&mut nested);
                map.insert(key, nested);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(sort_keys),
        _ => {}
    }
}

#[test]
fn committed_schemas_match_the_generated_contracts() {
    let dir = contracts_dir();
    let contracts = schema::contracts().expect("schema generation cannot fail");

    // Escape hatch: rewrite the committed contracts, then fall through to the same
    // comparison, which now passes. The developer reviews the diff with git.
    if std::env::var_os("UPDATE_SCHEMAS").is_some() {
        let written = schema::write_contracts(&dir).expect("regeneration cannot fail");
        println!("regenerated {written} event contracts in {}", dir.display());
    }

    assert!(
        !contracts.is_empty(),
        "no event contracts generated: the registry is empty, which is a crate bug"
    );

    for contract in &contracts {
        let path = dir.join(&contract.file_name);
        let committed = match fs::read_to_string(&path) {
            Ok(committed) => committed,
            Err(error) => panic!(
                "missing committed event contract: {}\n{}\n(underlying error: {error})",
                path.display(),
                REGENERATE_HINT,
            ),
        };
        if canonical(&committed) != canonical(&contract.schema_json) {
            panic!(
                "event contract drift: {}\n\n\
                The JSON Schema generated from the Rust types no longer matches the\n\
                committed contract.\n\
                - If the change is intentional: {REGENERATE_HINT}.\n\
                - If the change is breaking (removed or renamed fields, narrowed\n\
                  types): do not edit this subject's contract in place. Land it as a\n\
                  new version segment of the subject (`v1` next to `v0`) so existing\n\
                  consumers keep working, then {REGENERATE_HINT}.",
                path.display(),
            );
        }
    }

    let expected: HashSet<String> = contracts
        .iter()
        .map(|contract| contract.file_name.clone())
        .collect();
    assert_stale_contracts_absent(&dir, &expected);
}

/// Fails when `contracts/schemas/` holds files no type generates anymore.
fn assert_stale_contracts_absent(dir: &PathBuf, expected: &HashSet<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|error| {
        panic!(
            "cannot read committed contracts directory {}: {error}",
            dir.display()
        )
    });
    for entry in entries {
        let entry = entry.expect("directory entry is readable");
        let name = entry.file_name().to_string_lossy().into_owned();
        if !expected.contains(&name) {
            panic!(
                "stale committed contract with no matching Rust type: {}\n\
                The event was deleted or its subject changed; remove the file, or\n\
                {REGENERATE_HINT} and review.",
                entry.path().display(),
            );
        }
    }
}
