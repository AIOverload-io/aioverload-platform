-- Enable one principal, first writer wins: no row returned means the
-- principal was already enabled, so a duplicate call is an idempotent
-- no-op and the recorded state never moves. The row id is the
-- first-writer-wins signal; the fresh state for the answer is re-read
-- after the write.
UPDATE principals
SET disabled = false,
    updated_at = now()
WHERE id = $1
  AND disabled
RETURNING id
