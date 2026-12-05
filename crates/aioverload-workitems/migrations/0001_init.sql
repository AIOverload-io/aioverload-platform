-- aioverload-workitems own state (ADR-0025): the provider-neutral
-- WorkItem domain — the type catalog, the Epic→Story hierarchy, the status
-- machines, reporter/assignee/delegation references, agent proposals and
-- the append-only activity history — plus the shared command journal.
-- workflows owns Jobs and execution state; only foreign UUIDs are stored
-- here (current_job_id, analysis_execution_id), never execution state.

-- The type catalog: data, seeded with the two v0 types. `allowed_parent`
-- is the type a parent of this type must have; NULL means root-only.
CREATE TABLE work_item_types (
    name           text NOT NULL PRIMARY KEY,
    allowed_parent text
);
INSERT INTO work_item_types (name, allowed_parent) VALUES
    ('epic', NULL),
    ('story', 'epic');

-- The work items. Provider-neutral: no vendor columns. The status machine
-- is enforced in the ops layer; the CHECK constrains the vocabulary.
CREATE TABLE work_items (
    id                   uuid NOT NULL PRIMARY KEY,
    type_name            text NOT NULL REFERENCES work_item_types (name),
    parent_id            uuid REFERENCES work_items (id),
    title                text NOT NULL,
    description          text NOT NULL DEFAULT '',
    acceptance_criteria  text NOT NULL DEFAULT '',
    status               text NOT NULL CHECK (status IN ('backlog', 'ready', 'in_progress', 'in_review', 'done', 'cancelled')),
    reporter_id          uuid NOT NULL,
    assignee_id          uuid,
    delegation_id        uuid,
    assignment_seq       integer NOT NULL DEFAULT 0,
    current_job_id       uuid,
    analysis_execution_id uuid,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX work_items_parent_id ON work_items (parent_id);
CREATE INDEX work_items_status ON work_items (status);
CREATE INDEX work_items_assignee_id ON work_items (assignee_id);

-- The agent proposals: one per analysis, deduped by the effect id (the
-- step-execution id of the terminal record-proposal action).
CREATE TABLE proposals (
    id           uuid NOT NULL PRIMARY KEY,
    work_item_id uuid NOT NULL REFERENCES work_items (id),
    effect_id    uuid NOT NULL,
    run_id       uuid,
    summary      text NOT NULL DEFAULT '',
    body         text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (work_item_id, effect_id)
);

-- The append-only activity history: every state change and decision, with
-- its actor, in the same transaction as the change.
CREATE TABLE activity (
    id           bigserial PRIMARY KEY,
    work_item_id uuid NOT NULL REFERENCES work_items (id),
    kind         text NOT NULL,
    actor_id     uuid,
    detail       jsonb NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX activity_work_item_id ON activity (work_item_id);

-- The shared command journal (ADR-0016): the idempotence authority of every
-- workitems command face (the item commands and the record-proposal action
-- consumer). `outcome_subject` lets a guard-level replay republish the
-- recorded outcome event.
CREATE TABLE command_journal (
    command_id      uuid NOT NULL PRIMARY KEY,
    status          text NOT NULL,
    outcome         bytea,
    outcome_subject text,
    reserved_at     timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz
);
