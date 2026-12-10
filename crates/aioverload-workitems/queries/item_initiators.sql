-- The persisted workflow initiators of an item (ADR-0035 §5): the
-- reconciler's NotFound re-drives read them verbatim — the authenticated
-- human assigner/decider for an imported item, the reporter for a
-- human-reported one; an execution id with a NULL initiator is
-- unrepresentable since migration 0006 (the CHECK constraints), and the
-- reconciler warns and skips such a row rather than fabricating one.
SELECT analysis_initiator_id, implementation_initiator_id FROM work_items
WHERE id = $1
