-- The atomic freshness guard of the external upsert (ADR-0035 §4): only a
-- strictly NEWER external_updated_at moves the stored external data — an
-- equal or older delivery affects zero rows (a stale replay acknowledged,
-- never applied), so no read-then-write race exists. The item's own
-- imported fields (title, description) follow in the same transaction.
UPDATE work_item_external_refs
SET external_number = $2, url = $3, labels = $4, external_updated_at = $5, updated_at = now()
WHERE item_id = $1 AND external_updated_at < $5
