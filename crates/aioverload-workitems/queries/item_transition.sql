-- Atomic first-writer-wins status transition: only the expected current
-- status transitions; the activity row is written in the same transaction.
UPDATE work_items SET status = $2, updated_at = now() WHERE id = $1 AND status = $3
