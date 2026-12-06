-- aioverload-workitems — the Software Factory implementation track
-- (ADR-0026 §1): the Story machine gains `implementing` and `pr_review`,
-- the item carries the provider-neutral `target_repo` catalog key and the
-- implementation Job coordinates (foreign UUIDs only, like the analysis
-- ones), and every implementation attempt is recorded with the canonical
-- start input persisted at decide time — the reconciler re-drives a missing
-- start from THIS input, never a reconstruction from the mutable item row.

-- The extended status vocabulary (0001's CHECK is re-created, never edited).
ALTER TABLE work_items DROP CONSTRAINT work_items_status_check;
ALTER TABLE work_items ADD CONSTRAINT work_items_status_check
    CHECK (status IN ('backlog', 'ready', 'in_progress', 'in_review', 'implementing', 'pr_review', 'done', 'cancelled'));

-- The provider-neutral repository catalog key (never a URL, never
-- credentials) and the implementation Job coordinates.
ALTER TABLE work_items
    ADD COLUMN target_repo text,
    ADD COLUMN implementation_seq integer NOT NULL DEFAULT 0,
    ADD COLUMN implementation_job_id uuid,
    ADD COLUMN implementation_execution_id uuid;

-- One row per implementation attempt, inserted at decide time with the
-- canonical serialized start input and completed first-writer-wins by the
-- record-implementation effect. Provider-neutral: workitems never
-- interprets `pr_provider`, `pr_ref` or `branch`; the vendor ids stay in
-- the connector's own journal.
CREATE TABLE implementation_attempts (
    id            uuid PRIMARY KEY,
    work_item_id  uuid NOT NULL REFERENCES work_items (id),
    effect_id     uuid NOT NULL,           -- the record-implementation step-execution id (dedup key)
    execution_id  uuid NOT NULL,
    input         jsonb NOT NULL,          -- the canonical start input, persisted at decide time
    run_id        uuid,
    pr_provider   text,                    -- opaque provider tag, e.g. "github"
    pr_url        text,
    pr_ref        text,                    -- opaque provider reference (e.g. the PR number as text)
    base_sha      text,
    branch        text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (work_item_id, effect_id)
);
CREATE INDEX implementation_attempts_work_item_id ON implementation_attempts (work_item_id);
