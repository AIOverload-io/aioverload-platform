-- Read one project.
SELECT id, name, description, owner_id, status, created_at, updated_at FROM projects WHERE id = $1
