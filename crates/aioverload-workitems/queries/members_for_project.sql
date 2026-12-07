-- The members of a project, oldest first.
SELECT project_id, principal_id, added_by, created_at FROM project_members
WHERE project_id = $1 ORDER BY created_at, principal_id
