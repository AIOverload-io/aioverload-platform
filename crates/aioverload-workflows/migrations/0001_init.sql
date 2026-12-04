-- aioverload-workflows own state (ADR-0018): immutable published
-- definitions, the execution ownership/idempotence projection, approval
-- tasks, and the command journal. Execution *state* is never stored here —
-- the engine's `dbos` schema is the sole execution-state authority.

CREATE TABLE definitions (
    name         text NOT NULL,
    version      integer NOT NULL,
    spec         jsonb NOT NULL,
    sha256       text NOT NULL,
    published_by uuid NOT NULL,
    published_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

-- Published definitions are immutable: a definition change is a new version.
CREATE OR REPLACE FUNCTION reject_definition_mutation() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'published definitions are immutable'; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER definitions_immutable
    BEFORE UPDATE OR DELETE ON definitions
    FOR EACH ROW EXECUTE FUNCTION reject_definition_mutation();

-- The execution projection: ownership, causality and start idempotence —
-- never execution state (status and steps are queried from the engine).
CREATE TABLE executions (
    execution_id      text NOT NULL PRIMARY KEY,
    definition_name   text NOT NULL,
    definition_version integer NOT NULL,
    owner_id          uuid NOT NULL,
    job_id            uuid,
    correlation_id    uuid NOT NULL,
    causation_id      uuid NOT NULL,
    input_hash        text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- Approval tasks: the assignment and the decision, decided through the
-- guard with fresh owner resolution (ADR-0012).
CREATE TABLE approval_tasks (
    execution_id text NOT NULL,
    step_id      text NOT NULL,
    approver_id  uuid NOT NULL,
    status       text NOT NULL DEFAULT 'pending',
    decision     boolean,
    decided_by   uuid,
    decided_at   timestamptz,
    comment      text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (execution_id, step_id)
);

-- The command guard's idempotence journal: the only authority on whether a
-- command executes (ADR-0016). `reply_subject` lets a guard-level replay
-- republish the recorded reply on the correlated channel.
CREATE TABLE command_journal (
    command_id  uuid NOT NULL PRIMARY KEY,
    status      text NOT NULL,
    outcome     bytea,
    reply_subject text,
    reserved_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz
);
