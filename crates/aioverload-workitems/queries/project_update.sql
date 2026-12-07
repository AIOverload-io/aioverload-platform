-- Edit a project's mutable metadata (name, description), first-writer-wins
-- on the version the caller saw (ADR-0029 §8): only the writer holding the
-- row's current `updated_at` wins; the loser re-reads and replays (same
-- content) or conflicts. The optional owner transfer ($5, org-admin only
-- at the ops layer) rides the SAME atomic write so a metadata edit and an
-- ownership change can never tear — NULL leaves the owner untouched.
UPDATE projects SET name = $2, description = $3, updated_at = now(),
       owner_id = COALESCE($5, owner_id)
WHERE id = $1 AND updated_at = $4
