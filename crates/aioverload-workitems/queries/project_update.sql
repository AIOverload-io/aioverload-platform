-- Edit a project's mutable metadata (name, description).
UPDATE projects SET name = $2, description = $3, updated_at = now() WHERE id = $1
