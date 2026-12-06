-- Mark the cancel chain's first executed-but-Err'd cancel (journaled
-- Final — ADR-0026 §7). Atomic first-writer-wins: only the winner writes
-- the one `cancel_failed` activity, in the same transaction; later Errs of
-- the chain only trace. The marker also drives the envelope discipline — a
-- marked chain is re-driven with fresh envelopes.
UPDATE work_items SET cancel_failed_at = now()
WHERE id = $1 AND cancel_failed_at IS NULL
