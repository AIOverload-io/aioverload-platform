-- Disable one principal, first writer wins: no row returned means the
-- principal was already disabled, so a duplicate call is an idempotent
-- no-op and the recorded state never moves. The row id is the
-- first-writer-wins signal; the fresh state for the answer is re-read
-- after the write. This write runs inside the store's advisory-lock
-- critical section (Store::disable_principal_guarded): the fresh target
-- state and the last-admin lockout guard are decided under the same lock,
-- in the same transaction, before this update runs.
UPDATE principals
SET disabled = true,
    updated_at = now()
WHERE id = $1
  AND NOT disabled
RETURNING id
