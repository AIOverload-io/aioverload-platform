-- Re-parent an item (the hierarchy invariants are validated in the ops layer).
UPDATE work_items SET parent_id = $2, updated_at = now() WHERE id = $1
