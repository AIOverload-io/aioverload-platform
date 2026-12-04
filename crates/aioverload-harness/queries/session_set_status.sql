-- Set a session's status; the touch updates the change timestamp.
UPDATE sessions
SET status = $2, updated_at = now()
WHERE id = $1
