-- aioverload-workitems — the initiator invariant (ADR-0036 §5): an
-- execution with no persisted initiator becomes unrepresentable, and the
-- reconciler's runtime NULL→reporter fallback (the pre-0005 accommodation
-- of ADR-0035 §5) is deleted — never a fabricated initiator.
--
-- The backfill lands FIRST: the pre-0005 rows the fallback papered over
-- (an execution id committed, the initiator column still NULL) take their
-- reporter — exactly the value the fallback would have replayed, so no
-- re-drive diverges. Rows without an execution id keep their NULL
-- initiator: NULL execution + NULL initiator stays a valid shape.
UPDATE work_items
SET analysis_initiator_id = reporter_id
WHERE analysis_execution_id IS NOT NULL
  AND analysis_initiator_id IS NULL;

UPDATE work_items
SET implementation_initiator_id = reporter_id
WHERE implementation_execution_id IS NOT NULL
  AND implementation_initiator_id IS NULL;

-- THEN the invariant: from here on, an execution id without its persisted
-- initiator is rejected by the data layer itself.
ALTER TABLE work_items
    ADD CONSTRAINT work_items_analysis_initiator_check
        CHECK (analysis_execution_id IS NULL OR analysis_initiator_id IS NOT NULL),
    ADD CONSTRAINT work_items_implementation_initiator_check
        CHECK (implementation_execution_id IS NULL OR implementation_initiator_id IS NOT NULL);
