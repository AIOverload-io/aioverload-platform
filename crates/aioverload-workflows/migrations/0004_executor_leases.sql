-- DBOS executor identity leases and dead-executor detection (ADR-0039 §4, M3).
-- Both DBOS executors sharing this system database (`aioverload-workflows`
-- and `aioverload-app`'s LaunchDefinedAgent) claim one row per
-- (app_name, executor_id) BEFORE calling DBOS::launch(), heartbeat it while
-- alive, and release it on clean drain. A peer sweeps PENDING rows only for
-- executor ids with no live lease here, then hands them to DBOS's own
-- `SystemDatabase::reenqueue_for_recovery`, so a live executor's workflows
-- are never re-enqueued underneath it and no global leader is needed.
CREATE TABLE dbos_executor_leases (
    app_name text NOT NULL,
    executor_id text NOT NULL,
    boot_id uuid NOT NULL,
    lease_until timestamptz NOT NULL,
    fencing_epoch bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (app_name, executor_id)
);
