-- Edit an item's mutable fields (title, description, acceptance criteria,
-- target repository catalog key) and file a legacy item exactly once
-- (ADR-0029 §5, M4): the filing moves only from NULL to a value — an
-- already-filed item never moves (cross-project moves are a v1 non-goal,
-- refused in the ops layer before this write; a same-project re-file is
-- the idempotent no-op).
UPDATE work_items SET title = $2, description = $3, acceptance_criteria = $4, target_repo = $5, project_id = COALESCE(project_id, $6), updated_at = now()
WHERE id = $1
