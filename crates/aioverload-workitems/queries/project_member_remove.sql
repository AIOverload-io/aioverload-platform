-- Remove a project member; an absent remove is a no-op (the replay shape).
DELETE FROM project_members WHERE project_id = $1 AND principal_id = $2
