//! Identity and access for the AiOverload platform: who may do what, on which
//! resource, with whom — enforced by Cedar policies generated from route
//! contracts, deny by default, everything audited.
//!
//! The identity surface every service embeds:
//!
//! - [`principal`]: the three identity kinds — human, machine, agent — and
//!   the on-behalf-of delegation chain, where an agent's authority is always
//!   a strictly smaller subset of its delegator's.
//! - [`token`]: short-lived PASETO v4 public tokens (Ed25519) carrying the
//!   subject, kind, scopes and the delegation chain.
//! - [`apikey`]: machine API keys — generation, argon2id-hashed storage,
//!   constant-time verification.
//! - [`policy`]: the Cedar policy store — schema and policies as data,
//!   hot-reloadable, deny by default.
//! - [`policy_gen`]: the generator turning every service's route contracts
//!   into the Cedar schema and the baseline policies — the committed,
//!   drift-gated artifacts, one vocabulary for routes and tools alike.
//! - [`authorizer`]: the single decision function
//!   [`authorize(principal, action, resource, context)`](authorizer::Authorizer::authorize)
//!   plus the axum extractor handing handlers the guard-verified principal —
//!   no service ever checks permissions its own way.
//! - [`guard`]: the HTTP guard middleware — each route declares its
//!   action/resource contract; a route without one is denied; every decision
//!   is audited.
//! - [`nats_creds`]: scoped NATS credentials — the legacy self-signed account
//!   JWT, and the operator-mode user JWT signed by an account signing key;
//!   both derive their subject permissions from the principal's scopes.
//! - [`operator`]: operator-mode custody — the account-JWT build/rebuild, the
//!   least-privilege SYS push with bounded retry, and the bootstrap material.
//! - [`audit`]: audit events — allow, deny, delegated, revoked — published
//!   on `iam.v0.audit.*` through the [`aioverload_events`] bus.
//!
//! # Quickstart
//!
//! The server crate wires the pieces; a service embedding the guard does the
//! same three steps:
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use aioverload_iam::authorizer::Authorizer;
//! # use aioverload_iam::audit::AuditPublisher;
//! # use aioverload_iam::guard::{Guard, RouteContract};
//! # use aioverload_iam::policy::PolicyStore;
//! # use aioverload_iam::token::TokenAuthority;
//! # async fn demo(
//! #     contracts: Vec<RouteContract>,
//! #     source: Arc<dyn aioverload_iam::guard::PrincipalSource>,
//! #     bus: aioverload_events::bus::EventBus,
//! # ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! // 1. the policy store, hot-reloaded from the generated contracts
//! let store = Arc::new(PolicyStore::new());
//! let authorizer = Arc::new(Authorizer::new(store.clone()));
//!
//! // 2. the audit sink — the bus publisher here, the host adds its durable one
//! let audit = Arc::new(AuditPublisher::new(bus, "my-service"));
//!
//! // 3. the guard over every route
//! let guard = Arc::new(Guard::new(
//!     contracts,
//!     Arc::new(TokenAuthority::generate()?),
//!     source,
//!     authorizer,
//!     audit,
//!     vec![("GET".to_string(), "/openapi.json".to_string())],
//!     "my-service",
//! ));
//! async fn health() -> &'static str { "ok" }
//! let router = axum::Router::<()>::new()
//!     .route("/healthz", axum::routing::get(health))
//!     .layer(axum::middleware::from_fn_with_state(
//!         guard,
//!         aioverload_iam::guard::guard_middleware,
//!     ));
//! # Ok(())
//! # }
//! ```
//!
//! # Telemetry
//!
//! This crate is instrumented with the `tracing` re-exported through
//! [`aioverload_shared`]: spans and events flow into whatever subscriber the
//! embedding application installs. The library never installs a subscriber
//! itself — call [`aioverload_shared::init`] in the host application.
//!
//! Errors follow the shared convention: [`SharedResult`] — plain
//! `Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod apikey;
pub mod audit;
pub mod authorizer;
pub mod guard;
pub mod nats_creds;
pub mod operator;
pub mod policy;
pub mod policy_gen;
pub mod principal;
pub mod resource;
pub mod token;

pub use audit::{AuditEvent, AuditKind, AuditPublisher, AuditSink, BoxFuture, OutboxAuditSink};
pub use authorizer::{AuthContext, Authenticated, Authorizer, Decision, Resource};
pub use guard::{Access, Guard, ResourceSpec, RouteContract, RouteRegistry, Who};
pub use policy::{PolicySnapshot, PolicyStore};
pub use principal::{Actor, Principal, PrincipalKind};
pub use resource::{AttributeResolver, ResourceAttributes};
pub use token::{IssuedToken, TokenAuthority, TokenClaims, TokenRequest, TokenVerifier};

// One version-sensitive copy of the shared plumbing, re-exported so consumers
// see the same types this crate uses in its signatures.
pub use aioverload_shared::SharedResult;
