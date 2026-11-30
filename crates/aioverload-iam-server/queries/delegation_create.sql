-- Record a delegation: the strictly smaller subset, with its expiry.
INSERT INTO delegations (id, agent_id, delegator_id, scopes, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING issued_at
