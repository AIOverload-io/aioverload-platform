-- Edit an item's mutable fields (title, description, acceptance criteria).
UPDATE work_items SET title = $2, description = $3, acceptance_criteria = $4, updated_at = now()
WHERE id = $1
