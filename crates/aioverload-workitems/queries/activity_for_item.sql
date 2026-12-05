-- The activity history of an item, oldest first.
SELECT id, work_item_id, kind, actor_id, detail, created_at FROM activity WHERE work_item_id = $1 ORDER BY id
