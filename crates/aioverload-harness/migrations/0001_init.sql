-- The harness session store: sessions and their events. SQL-first: this
-- file is the schema's source of truth; queries live in queries/*.sql and
-- are compile-time checked by sqlx. Migrations are immutable once
-- committed — a change ships as a new migration file.

CREATE TABLE sessions (
    id               uuid PRIMARY KEY,
    principal_id     uuid NOT NULL,
    provider_profile text NOT NULL,
    model            text NOT NULL,
    system_prompt    text NOT NULL DEFAULT '',
    env_id           uuid,
    tools            jsonb NOT NULL DEFAULT '[]',
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'stopped')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX sessions_principal_idx ON sessions (principal_id);

CREATE TABLE session_events (
    id         uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    seq        bigint NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('started', 'message', 'agent_message', 'tool_call', 'tool_result', 'error', 'exit')),
    payload    jsonb NOT NULL,
    at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (session_id, seq)
);

CREATE INDEX session_events_session_idx ON session_events (session_id, seq);
