-- Clear the assignment back to ready (the reconciler on a terminal
-- Failed/TimedOut/Cancelled execution), keeping the assignment history.
UPDATE work_items SET status = 'ready', updated_at = now() WHERE id = $1 AND status = 'in_progress'
