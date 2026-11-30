-- The delegations that concern one principal: the ones it received as an
-- agent, and the ones it granted as a delegator.
SELECT
    d.id,
    d.agent_id,
    d.delegator_id,
    d.scopes,
    d.issued_at,
    d.expires_at,
    d.revoked_at
FROM delegations d
WHERE d.agent_id = $1 OR d.delegator_id = $1
ORDER BY d.issued_at DESC
