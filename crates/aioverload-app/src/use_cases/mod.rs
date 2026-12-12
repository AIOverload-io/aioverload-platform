//! Cross-domain application use cases owned by `aioverload-app` (ADR-0039
//! §1). Domain invariants stay in their domain crates; Story assignment and
//! decision orchestration stay solely in `aioverload-workitems::ops` (no
//! `factory.rs`), and `aioverload-workflows` stays the only generic JSON
//! workflow interpreter.

pub mod launch;
