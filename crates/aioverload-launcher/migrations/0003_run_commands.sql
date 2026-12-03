-- The run command journal: idempotent run.create and run.stop (ADR-0016).
-- SQL-first (ADR-0008): this file is the schema's source of truth; queries
-- live in queries/*.sql and are compile-time checked by sqlx against this
-- schema, with the offline cache committed under .sqlx/.
--
-- One row per command id, whatever the face (HTTP today, NATS next): the
-- first writer wins the claim, completed rows replay their stored result
-- verbatim, and an in_progress row past its lease is reconciled by the
-- service against the run row — never silently re-run when re-running
-- could double the effect.

CREATE TABLE run_commands (
    command_id   uuid PRIMARY KEY,
    -- the run the command targets; for create, the caller-generated run id
    -- the command binds (the get-or-create key)
    run_id       uuid NOT NULL,
    -- what the command does; same id with a different kind, run or payload
    -- is an honest conflict
    kind         text NOT NULL CHECK (kind IN ('create', 'stop')),
    -- sha256 of the canonical request (kind, run, owner, content)
    request_hash text NOT NULL,
    -- in_progress (lease-bounded) -> completed (result stored, terminal)
    -- | failed_transient (retryable: a redelivery takes over and re-runs)
    -- | failed_terminal (replayed as-is, never re-run)
    status       text NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed_transient', 'failed_terminal')),
    -- the stored result (the run record the command produced), replayed
    -- verbatim on redelivery
    result       jsonb,
    -- the stored error for the failed states
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- an in_progress row past its lease lost its executor: the service
    -- reconciles it against the run row (the database clock decides, one
    -- clock for every replica)
    lease_until  timestamptz NOT NULL
);

-- The journal is inspected per run (ops tooling, tests).
CREATE INDEX run_commands_run_id ON run_commands (run_id);
