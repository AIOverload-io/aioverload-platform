-- The scopes of a principal, granted rows only — the fresh answer of the
-- grant/revoke route. For an agent this lists what was granted to the agent
-- principal itself; the scopes an agent ACTS with are its active
-- delegation's effective scopes (see principal_get.sql).
SELECT scope
FROM principal_scopes
WHERE principal_id = $1
ORDER BY scope
