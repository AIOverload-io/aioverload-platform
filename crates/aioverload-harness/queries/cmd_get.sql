-- Read one command row, with the lease freshness decided by the database
-- clock (one clock for every replica).
SELECT command_id, session_id, kind, request_hash, status, result, error,
       (lease_until > now()) AS lease_fresh
FROM session_commands
WHERE command_id = $1
