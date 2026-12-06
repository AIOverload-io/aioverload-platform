-- Settle a cancelled Story's cancel chain (ADR-0026 §7 review follow-up):
-- every recorded execution is authoritatively terminal (or its cancel
-- answered Ok — terminal per the contract). Atomic first-writer-wins: only
-- the winner writes the one `cancel_settled` activity, in the same
-- transaction; concurrent reconciliations never duplicate it.
UPDATE work_items SET cancel_settled_at = now()
WHERE id = $1 AND status = 'cancelled' AND cancel_settled_at IS NULL
