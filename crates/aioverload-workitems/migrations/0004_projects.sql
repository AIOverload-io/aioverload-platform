-- aioverload-workitems — the Project concept (ADR-0029 §2): the minimal
-- Project aggregate — projects, their members and their repository
-- references — plus the nullable `work_items.project_id` filing column
-- (§11: existing rows stay "unfiled", no synthetic default project is
-- fabricated; a later migration sets NOT NULL only after an explicit
-- operator backfill). workitems owns the work-organization domain: ids
-- stay caller-supplied or `Uuid::now_v7()` at the ops layer (the item
-- pattern — the DB never generates ids); `owner_id`, `principal_id` and
-- `added_by` reference iam principals with no FK (cross-service, like
-- `reporter_id`); the connector catalog stays the provider axis.

-- The aggregate root. `name` is display only — the stable identity is the
-- id, names are not unique; the status machine is `active`/`archived`
-- (archive is reversible; deletion does not exist in v1).
CREATE TABLE projects (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    owner_id    uuid NOT NULL,
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Membership: idempotent add by the composite primary key, no role column
-- in v1. The project owner is NOT duplicated here (§2): owner access
-- rides the `owner` attribute arm, members ride the new `members` arm —
-- no second copy of one fact.
CREATE TABLE project_members (
    project_id   uuid NOT NULL REFERENCES projects (id),
    principal_id uuid NOT NULL,
    added_by     uuid NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, principal_id)
);
CREATE INDEX project_members_principal_id ON project_members (principal_id);

-- Repository references — the business axis (§3): which repositories
-- belong to which project. The opaque `key` is the single join point with
-- the connector's provider catalog (SAME key space, shape-validated at
-- registration: non-empty slug, no `/`, no whitespace); `external_ref`
-- and `url` are display references, never authoritative, never used for
-- calls; `provider` is 'github' in v1 (== the connector segment on the
-- action wire).
CREATE TABLE project_repositories (
    project_id   uuid NOT NULL REFERENCES projects (id),
    key          text NOT NULL,
    provider     text NOT NULL,
    external_ref text,
    url          text,
    added_by     uuid NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, key)
);

-- The filing column (§11): nullable in the transition — new creates
-- require the project only from M4; unfiled legacy items keep today's
-- exact behavior until an operator backfill files them.
ALTER TABLE work_items ADD COLUMN project_id uuid REFERENCES projects (id);
CREATE INDEX work_items_project_id ON work_items (project_id);
