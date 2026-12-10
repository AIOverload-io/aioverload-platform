-- The persisted workflow initiators of an item (ADR-0035 §5): the
-- reconciler's NotFound re-drives read them verbatim — the authenticated
-- human assigner/decider for an imported item, the reporter for a
-- human-reported one; a NULL (a pre-0005 row) falls back to the reporter,
-- so a re-drive never diverges from the original start.
SELECT analysis_initiator_id, implementation_initiator_id FROM work_items
WHERE id = $1
