-- Read one project membership row (the add's replay read).
SELECT project_id, principal_id, added_by, created_at FROM project_members
WHERE project_id = $1 AND principal_id = $2
