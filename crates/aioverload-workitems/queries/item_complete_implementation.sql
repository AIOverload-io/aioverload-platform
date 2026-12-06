-- The record-implementation effect's transition (ADR-0026 §6): pr_review
-- only when the completed attempt is the CURRENT one and the Story is still
-- implementing — a late effect on an old attempt, or on a cancelled Story,
-- never moves the Story (the attempt row still completes honestly).
UPDATE work_items SET status = 'pr_review', updated_at = now()
WHERE id = $1 AND status = 'implementing' AND implementation_execution_id = $2
