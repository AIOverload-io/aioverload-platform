-- Read one project repository reference (the registration's replay read).
SELECT project_id, key, provider, external_ref, url, added_by, created_at FROM project_repositories
WHERE project_id = $1 AND key = $2
