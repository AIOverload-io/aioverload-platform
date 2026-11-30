//! Event-driven library for the AiOverload platform, NATS first: typed versioned
//! subjects, a common event envelope, request-reply, JetStream, and the canonical
//! lifecycle events every service shares.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bus;
pub mod events;
pub mod lifecycle;
pub mod rpc;
pub mod stream;
pub mod subject;

pub use bus::{BusOptions, EventBus, Received};
pub use events::{EventEnvelope, SCHEMA_VERSION};
pub use subject::{Subject, SubjectBuilder, SubjectFilter, Version};

// One version-sensitive copy of the shared plumbing, re-exported so consumers see
// the same types this crate uses in its signatures.
pub use aioverload_shared::SharedResult;
