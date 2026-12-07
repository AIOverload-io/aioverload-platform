-- The list face's SQL-scoped rows (ADR-0029 §4/§8): a signed-in caller sees
-- the projects they own or belong to; the org-admin caller ($2, narrowed at
-- the handler from the guard-verified roles — the iam-server
-- admin-vs-caller read pattern) sees every row. The scoping is a row
-- filter, not a denial: the face answers 200 with the caller's rows.
SELECT p.id, p.name, p.description, p.owner_id, p.status, p.created_at, p.updated_at
FROM projects p
WHERE $2::boolean
   OR p.owner_id = $1
   OR EXISTS (
       SELECT 1 FROM project_members m
       WHERE m.project_id = p.id AND m.principal_id = $1
   )
ORDER BY p.created_at, p.id
