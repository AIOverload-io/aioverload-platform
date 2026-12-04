-- The envelope-level view of a command, for the messaging face: the
-- targeted session, the command kind (the reply-NULL fallback reconstructs
-- the per-verb reply shape from it), the status, the stored result and
-- error, the recorded reply, and lease freshness by the database clock.
SELECT
    session_id,
    kind,
    status,
    result,
    error,
    reply,
    (lease_until > now()) AS lease_fresh
FROM session_commands
WHERE command_id = $1
