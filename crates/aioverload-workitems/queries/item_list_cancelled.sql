-- The reconciler's cancel sweep (ADR-0026 §7): every cancelled item still
-- carrying an execution id whose cancel chain is not settled yet — the
-- authoritative execution read decides whether a cancel must be (re-)driven
-- and whether the chain settles.
SELECT id, analysis_execution_id, implementation_execution_id FROM work_items
WHERE status = 'cancelled' AND cancel_settled_at IS NULL
  AND (analysis_execution_id IS NOT NULL OR implementation_execution_id IS NOT NULL)
