-- Remove a project's repository reference; an absent remove is a no-op
-- (the replay shape).
DELETE FROM project_repositories WHERE project_id = $1 AND key = $2
