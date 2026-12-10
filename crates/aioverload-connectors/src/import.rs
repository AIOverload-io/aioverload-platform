//! The durable external work-item import client (ADR-0035 §6, R2): how a
//! verified import-trigger delivery hands one issue to the workitems
//! service — the guarded, journaled NATS `import_external` command with a
//! fresh proof and a deterministic envelope, published to JetStream and
//! acknowledged within a bounded wait. The connector never calls the
//! workitems HTTP face (there is no import route): the command is internal
//! guarded traffic (ADR-0013, ADR-0016), and the workitems command guard
//! authenticates, authorizes, audits and journals it like every command.
//!
//! The durability rule is the ADR-0032 §4 ingress discipline: the
//! `EventBus::publish_command` JetStream PublishAck is awaited BEFORE the
//! ingress answers its 202 — a publish failure is the honest 502, never an
//! accepted-but-lost delivery. The correlated workitems reply is NEVER
//! awaited: the business outcome (the upsert, or a deterministic refusal)
//! is the service's journaled record, not the webhook response's — a 202
//! here means exactly "durably accepted", never "imported".

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{ProofMinter, command_subject};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use aioverload_shared::SharedResult;
use serde_json::Value;
use uuid::Uuid;

use crate::ids;

/// The import publish's bound (ADR-0035 §6): the same 5 s pattern as the
/// start leg, inside the vendor's ack window.
pub const IMPORT_BOUND: Duration = Duration::from_secs(5);

/// The workitems command domain and verb the import drives — the R1
/// contract's coordinates, hard-coded exactly like the start client's
/// `workflows` domain: the connector speaks the committed wire, it does not
/// negotiate it.
const WORKITEMS_DOMAIN: &str = "workitems";
/// The import command's verb on the item kind.
const IMPORT_VERB: &str = "import_external";

/// One external issue upsert, as an import-trigger delivery drives it.
#[derive(Debug, Clone)]
pub struct ImportRequest {
    /// The delivery id — the deterministic envelope derivation's input.
    pub delivery_id: String,
    /// The deterministic internal id of the imported issue (the mirrored
    /// [`ids::external_item_id`] derivation) — the command's subject
    /// resource id, which the service recomputes and requires.
    pub item_id: Uuid,
    /// The `ExternalWorkItemUpsert` payload, as plain JSON — the connector
    /// never imports the workitems crate; the committed schema is the
    /// contract and the service validates it.
    pub payload: Value,
}

/// The durable import client: the bus and the proof minter (the
/// connector's own iam credential).
pub struct ImportClient {
    /// The bus the import command rides.
    bus: EventBus,
    /// Mints the import command's proof.
    minter: Arc<dyn ProofMinter>,
    /// The connector's service name, as the envelope source.
    service: String,
}

impl ImportClient {
    /// Builds the client.
    #[must_use]
    pub fn new(bus: EventBus, minter: Arc<dyn ProofMinter>, service: impl Into<String>) -> Self {
        ImportClient {
            bus,
            minter,
            service: service.into(),
        }
    }

    /// Publishes the guarded, journaled import command to
    /// `workitems.v0.item.<derived-id>.cmd.import_external` and awaits the
    /// JetStream PublishAck within [`IMPORT_BOUND`]. The envelope id is the
    /// deterministic delivery derivation: a redelivery re-publishes the
    /// *same* envelope, and the workitems journal deduplicates it — a crash
    /// or a lost response after the ack is healed by the redelivery, never
    /// by a duplicate item. No correlated reply is awaited: the 202 this
    /// ack authorizes means "durably accepted", and the business outcome
    /// stays the service's journaled record.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof mint fails, the publish is rejected
    /// or the ack does not arrive within the bound — the caller maps the
    /// failure to the vendor's redelivery signal (502) and the ledger's
    /// `failed`.
    pub async fn publish(&self, request: &ImportRequest) -> SharedResult<()> {
        let subject = command_subject(
            WORKITEMS_DOMAIN,
            Version::V0,
            "item",
            request.item_id.to_string(),
            IMPORT_VERB,
        )?;
        let mut envelope = EventEnvelope::new(self.service.clone(), request.payload.clone());
        envelope.id = ids::import_envelope_id(&request.delivery_id);
        envelope.correlation_id = Some(request.item_id);

        tokio::time::timeout(
            IMPORT_BOUND,
            self.bus
                .publish_command(&subject, &envelope, self.minter.as_ref()),
        )
        .await
        .map_err(|_| {
            format!(
                "the import publish was not acknowledged within {}s",
                IMPORT_BOUND.as_secs()
            )
        })??;
        Ok(())
    }
}
