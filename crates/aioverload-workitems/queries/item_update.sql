-- Edit an item's mutable fields (title, description, acceptance criteria,
-- target repository catalog key).
UPDATE work_items SET title = $2, description = $3, acceptance_criteria = $4, target_repo = $5, updated_at = now()
WHERE id = $1
