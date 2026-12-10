-- Attach the external reference of an imported item (ADR-0035 R1), in the
-- same transaction as the item insert: the UNIQUE (provider,
-- repository_key, external_id) triple is the external identity — a
-- concurrent same-issue delivery conflicts here (or on the item's primary
-- key) and falls back to the freshness-guarded update.
INSERT INTO work_item_external_refs (item_id, provider, repository_key, external_id, external_number, url, labels, external_updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
