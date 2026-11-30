-- One delegation with its delegator's kind, for the guard's chain check.
SELECT
    d.id,
    d.agent_id,
    d.delegator_id,
    dp.kind AS delegator_kind,
    d.scopes,
    d.expires_at,
    d.revoked_at
FROM delegations d
JOIN principals dp ON dp.id = d.delegator_id
WHERE d.id = $1
