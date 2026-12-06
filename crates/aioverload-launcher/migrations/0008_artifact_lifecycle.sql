-- The artifact lifecycle metadata of ADR-0027 §2: integrity, honest typing
-- and retention bookkeeping on every NEW upload. Existing rows keep NULL —
-- "legacy, unverified" forever: the bytes live in the object store, so no
-- SQL backfill can pretend to compute a hash, and no row is ever deleted
-- for lacking metadata.
ALTER TABLE run_artifacts
    ADD COLUMN sha256          text,        -- 64 lowercase hex chars, NULL = legacy/unverified
    ADD COLUMN content_type    text,        -- NULL = legacy; served as application/octet-stream
    ADD COLUMN schema_version  integer,     -- NULL = legacy; new uploads write 1
    ADD COLUMN retention_class text,        -- 'run-output' | 'run-events' | 'change-set'; NULL = legacy
    ADD COLUMN expires_at      timestamptz, -- computed at upload when the class has a configured duration
    ADD COLUMN deleted_at      timestamptz; -- tombstone; NULL = live

CREATE INDEX run_artifacts_run_idx    ON run_artifacts (run_id);
CREATE INDEX run_artifacts_expiry_idx ON run_artifacts (expires_at)
    WHERE expires_at IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX run_artifacts_tombstone_idx ON run_artifacts (deleted_at)
    WHERE deleted_at IS NOT NULL;

-- serves the artifact sweep's terminal-run join and the run-event purge
-- (terminal status + finished_at cutoff) without a status-only scan
CREATE INDEX runs_status_finished_idx ON runs (status, finished_at);
