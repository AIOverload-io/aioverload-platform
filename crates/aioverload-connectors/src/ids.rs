//! Deterministic id derivation (UUIDv5) — the idempotence backbone of the
//! import trigger family (ADR-0033 §4, ADR-0035 §6). A redelivery keeps the
//! vendor's delivery id, so it re-derives the *same* envelope id, and the
//! workitems command journal — not the connector's ledger — is what
//! deduplicates the import. Nothing here reads a clock or a RNG.

use uuid::Uuid;

/// Namespace for the imported item id (ADR-0033 §4, ADR-0035 R1/R2): the
/// EXACT namespace the workitems service derives its import ids in
/// (`aioverload-workitems/src/ids.rs`) — the connector mirrors the
/// derivation so its upsert commands address the id the service recomputes
/// and requires. The pinned vector below is the contract: a drift on either
/// side breaks a test, never silently the import.
const NS_EXTERNAL_ITEM: Uuid = Uuid::from_u128(0x8a9b0c1d_2e3f_4a5b_6c7d_8e9f0a1b2c3d);
/// Namespace for the import command envelope id (ADR-0035 §6): v5 over the
/// delivery id — a redelivery keeps the vendor's delivery id, so it
/// re-publishes the *same* envelope and the workitems command journal
/// deduplicates it.
const NS_IMPORT_ENVELOPE: Uuid = Uuid::from_u128(0x8192a3b4_c5d6_71d2_f3ae_112233445566);

/// The internal id of an imported external issue (ADR-0033 §4): v5 over
/// `<provider>/<repository_key>/<external_id>` — the EXACT derivation the
/// workitems service recomputes and requires the command's subject id to
/// equal (ADR-0035 R1). `provider` and `repository_key` are slash-free
/// slugs (the service validates them), so the encoding is unambiguous; the
/// provider-defined `external_id` is the last segment.
#[must_use]
pub fn external_item_id(provider: &str, repository_key: &str, external_id: &str) -> Uuid {
    Uuid::new_v5(
        &NS_EXTERNAL_ITEM,
        format!("{provider}/{repository_key}/{external_id}").as_bytes(),
    )
}

/// The import command envelope id of one delivery (ADR-0035 §6): v5 over
/// the delivery id in its own namespace — the `Nats-Msg-Id` and the
/// workitems command guard's idempotence key of the import command, so a
/// redelivery (a crash or a lost response after the durable accept)
/// re-publishes the *same* envelope and the journal replays it.
#[must_use]
pub fn import_envelope_id(delivery_id: &str) -> Uuid {
    Uuid::new_v5(&NS_IMPORT_ENVELOPE, delivery_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_external_item_id_mirrors_the_workitems_derivation() {
        // the EXACT vector the workitems service pins
        // (`aioverload-workitems/src/ids.rs`) — the connector addresses its
        // import commands at the id the service recomputes, so a drift on
        // either side fails one of the two pinned tests, never silently
        // the import
        assert_eq!(
            external_item_id("github", "factory-smoke", "12345"),
            Uuid::parse_str("e6fab3fc-4542-591e-a653-0b4fd05d9558").expect("a uuid")
        );
        // the same external id under another provider or another
        // repository is another item (ADR-0033 §6: no #42 collision)
        assert_ne!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("gitlab", "factory-smoke", "12345")
        );
        assert_ne!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("github", "factory-mono", "12345")
        );
    }

    #[test]
    fn the_import_envelope_id_is_pinned() {
        assert_eq!(
            import_envelope_id("delivery-1"),
            Uuid::parse_str("911640ed-b842-5d9d-bdf7-8ebdc96e20f3").expect("a uuid")
        );
        assert_ne!(
            import_envelope_id("delivery-1"),
            import_envelope_id("delivery-2")
        );
        // the envelope derivation never collides with the item derivation
        assert_ne!(
            import_envelope_id("delivery-1"),
            external_item_id("github", "factory-smoke", "12345")
        );
    }
}
