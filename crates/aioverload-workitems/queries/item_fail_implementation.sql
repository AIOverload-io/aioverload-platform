-- The reconciler on a terminal Failed/TimedOut/Cancelled implementation
-- execution (ADR-0026 §1): back to in_review — the approved proposal still
-- stands, the human decides again. First-writer-wins on `implementing`; a
-- concurrently cancelled Story keeps its status.
UPDATE work_items SET status = 'in_review', updated_at = now() WHERE id = $1 AND status = 'implementing'
