-- The launcher store: agent runs, their streamed events and their artifacts.
-- SQL-first (ADR-0008): this file is the schema's source of truth; queries
-- live in queries/*.sql and are compile-time checked by sqlx against this
-- schema, with the offline cache committed under .sqlx/.

-- One agent run: the whole story of a launch, resumable from this table.
CREATE TABLE runs (
    id            uuid PRIMARY KEY,
    -- the launching principal: the run's owner the Cedar owner arm checks
    owner_id      uuid NOT NULL,
    -- the harness catalog id and the adapter kind that drives it
    harness       text NOT NULL,
    harness_kind  text NOT NULL,
    -- the task the harness was spawned with
    prompt        text NOT NULL,
    -- the pipeline state machine
    status        text NOT NULL CHECK (status IN ('launching', 'running', 'succeeded', 'failed', 'stopped')),
    -- the sandbox environment the harness runs in, once created
    env_id        uuid,
    -- the ours-harness session, for kind = ours
    session_id    uuid,
    -- the delegated agent principal and its delegation record, once minted
    agent_id      uuid,
    delegation_id uuid,
    -- how the harness process ended
    exit_code     integer,
    -- the last pipeline error, when the run failed
    error         text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz
);

-- The run's streamed output: every adapter event, in order, replayable.
CREATE TABLE run_events (
    run_id     uuid NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- per-run ordering; events are appended as they stream
    seq        bigint NOT NULL,
    -- the event kind (thread.started, turn.started, item.completed, ...)
    kind       text NOT NULL,
    -- the typed event payload
    data       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, seq)
);

-- Artifacts recorded per run: the raw output log, the event log and the
-- workspace export, by URI in the object store.
CREATE TABLE run_artifacts (
    id          uuid PRIMARY KEY,
    run_id      uuid NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- output-log | event-log | workspace-export
    kind        text NOT NULL,
    -- the object-store URI the artifact landed on
    uri         text NOT NULL,
    size_bytes  bigint,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX run_events_run_idx ON run_events (run_id, seq);
CREATE INDEX runs_status_idx ON runs (status);
