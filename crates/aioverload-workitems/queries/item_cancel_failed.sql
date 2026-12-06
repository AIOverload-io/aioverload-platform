-- Whether the Story's cancel chain already produced an executed-but-Err'd
-- cancel (journaled Final — ADR-0026 §7): the drive re-publishes with a
-- FRESH envelope then; the deterministic envelope covers first attempts,
-- transport retries and recorded-Ok replays only.
SELECT cancel_failed_at IS NOT NULL AS answered_err FROM work_items WHERE id = $1
