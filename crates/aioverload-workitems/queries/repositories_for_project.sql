-- The repository references of a project, oldest first.
SELECT project_id, key, provider, external_ref, url, added_by, created_at FROM project_repositories
WHERE project_id = $1 ORDER BY created_at, key
