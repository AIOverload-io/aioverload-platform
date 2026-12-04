-- The session command journal (ADR-0016): one row per command id, whatever
-- the face (HTTP today, the NATS command face next). The envelope id is the
-- idempotency key, durably unique in this owning service; redelivery —
-- a retried HTTP call today, a redelivered JetStream command tomorrow —
-- never doubles an effect. 0001 is untouched: this is a new migration.
--
-- SQL-first (ADR-0008): queries live in queries/*.sql, compile-time checked
-- by sqlx against this schema, the offline cache committed under .sqlx/.

CREATE TABLE session_commands (
    -- the caller-supplied idempotency key (for create: the client-generated
    -- session id itself, per ADR-0016)
    command_id   uuid PRIMARY KEY,
    -- the session the command targets (created by it, or messaged/stopped
    -- in it); no foreign key: the journal is history, not a live reference
    session_id   uuid NOT NULL,
    -- what the command does; same id with a different kind, session or
    -- payload is an honest conflict, never a silent overwrite
    kind         text NOT NULL CHECK (kind IN ('create', 'message', 'stop')),
    -- sha256 of the canonical request (kind, session, payload)
    request_hash text NOT NULL,
    -- in_progress (lease-bounded) -> completed (result stored, terminal)
    -- | failed_transient (retryable: a redelivery takes over and re-runs)
    -- | failed_terminal (replayed as-is, never re-run — e.g. the executor
    -- crashed mid-turn and the outcome is honestly unknown)
    status       text NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed_transient', 'failed_terminal')),
    -- the stored result, replayed verbatim on redelivery (the session
    -- record for create; the turn id, its outcome and its event window
    -- for message; the stopped flag for stop)
    result       jsonb,
    -- the stored error for the failed states
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- an in_progress row past its lease lost its executor and is
    -- reconciled (the database clock decides — one clock for every replica)
    lease_until  timestamptz NOT NULL
);

-- The journal is inspected per session (ops tooling, tests).
CREATE INDEX session_commands_session_id ON session_commands (session_id);
