-- Disable one principal, first writer wins: no row returned means the
-- principal was already disabled, so a duplicate call is an idempotent
-- no-op and the recorded state never moves. The row id is the
-- first-writer-wins signal; the fresh state for the answer is re-read
-- after the write. The last-admin lockout guard lives in the handler (a
-- fresh count of the enabled org-admins beside the target) — this write
-- is the plain lifecycle cut.
UPDATE principals
SET disabled = true,
    updated_at = now()
WHERE id = $1
  AND NOT disabled
RETURNING id
