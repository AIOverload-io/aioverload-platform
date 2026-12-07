-- The Project authorization facts (ADR-0029 §4): the owner (the `owner`
-- arm) and every member (the `members` arm), one row fresh at decision
-- time — the attribute resolver's only source. The owner is NOT
-- duplicated into project_members (§2), so the two arms never carry one
-- fact twice.
SELECT p.owner_id,
       COALESCE(ARRAY_AGG(m.principal_id ORDER BY m.created_at, m.principal_id) FILTER (WHERE m.principal_id IS NOT NULL), '{}') AS members
FROM projects p
LEFT JOIN project_members m ON m.project_id = p.id
WHERE p.id = $1
GROUP BY p.id
