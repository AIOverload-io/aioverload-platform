-- Archive or restore a project (ADR-0029 §4): the atomic first-writer-wins
-- status change — only the expected current status transitions (the item
-- transition discipline); a re-run of a settled change loses and replays.
UPDATE projects SET status = $2, updated_at = now() WHERE id = $1 AND status = $3
