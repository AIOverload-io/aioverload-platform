-- Every proposal of an item, oldest first.
SELECT id, work_item_id, effect_id, run_id, summary, body, created_at FROM proposals WHERE work_item_id = $1 ORDER BY created_at
