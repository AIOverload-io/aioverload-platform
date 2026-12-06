-- aioverload-workitems — the cancel chain's settlement markers (ADR-0026 §7
-- review follow-up). Once every recorded execution of a cancelled Story is
-- authoritatively terminal (or its cancel answered Ok — terminal per the
-- contract), the chain is settled: `cancel_settled_at` is the atomic
-- first-writer-wins marker that excludes the item from the cancelled sweep
-- and bounds the `cancel_settled` activity to one row. `cancel_failed_at`
-- is the same kind of marker for the chain's first executed-but-Err'd
-- cancel (journaled Final): it bounds the `cancel_failed` activity to one
-- row per Story's cancel chain and drives the fresh-envelope re-drive
-- discipline — later Errs only trace, the retries continue.
ALTER TABLE work_items
    ADD COLUMN cancel_settled_at timestamptz,
    ADD COLUMN cancel_failed_at timestamptz;
