-- Read one work-item type (its allowed parent, NULL for root-only).
SELECT name, allowed_parent FROM work_item_types WHERE name = $1
