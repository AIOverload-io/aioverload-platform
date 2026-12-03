-- Records the exact reply a command face answered, for verbatim replay.
-- Deliberately not a state transition: the status and updated_at stay as
-- the operation left them (a reply record is bookkeeping, not a transition),
-- and zero rows updated is a valid outcome (a command whose envelope id
-- differs from its run id has no row here — the run-level journal stays
-- the authority).
UPDATE run_commands
SET reply = $2
WHERE command_id = $1
RETURNING command_id
