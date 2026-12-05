-- Append one activity row (in the same transaction as the change it records).
INSERT INTO activity (work_item_id, kind, actor_id, detail) VALUES ($1, $2, $3, $4)
