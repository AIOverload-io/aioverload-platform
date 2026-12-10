-- Read one item's external reference — the update path's existence check
-- (an item standing under the derived import id WITHOUT a reference row is
-- a platform-native item occupying the id: a deterministic conflict, never
-- a silent no-op).
SELECT item_id, provider, repository_key, external_id, external_number, url, labels, external_updated_at, created_at, updated_at
FROM work_item_external_refs
WHERE item_id = $1
