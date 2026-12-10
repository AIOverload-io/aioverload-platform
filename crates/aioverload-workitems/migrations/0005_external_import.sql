-- aioverload-workitems — the external work-item import (ADR-0035 R1, the
-- one-way provider-neutral intake of ADR-0033 §4–§6): the 1:1 external
-- reference of an imported item and the persisted workflow initiators of
-- the imported item's human chain. The internal UUID stays authoritative;
-- the deterministic ids derive in the service (never in the DB):
--
-- - the imported item's id is UUIDv5 over
--   `<provider>/<repository_key>/<external_id>` in the
--   `8a9b0c1d-2e3f-4a5b-6c7d-8e9f0a1b2c3d` namespace
--   (`ids::external_item_id` — the R2 connector mirrors this exact
--   derivation);
-- - the shared import Epic's id is UUIDv5 over
--   `<project_id>/<provider>/<repository_key>` in the
--   `9b0c1d2e-3f4a-5b6c-7d8e-9f0a1b2c3d4e` namespace
--   (`ids::import_epic_id`).
--
-- One reference row per imported item (1:1 by the primary key); the
-- UNIQUE triple is the external identity — GitHub and GitLab can both
-- have a `#42` without collision. `labels` is data only (stored and
-- displayed, never routed on); `external_updated_at` is the provider's
-- clock and the freshness authority of the upsert's atomic guard.
CREATE TABLE work_item_external_refs (
    item_id             uuid NOT NULL PRIMARY KEY REFERENCES work_items (id),
    provider            text NOT NULL,
    repository_key      text NOT NULL,
    external_id         text NOT NULL,
    external_number     text NOT NULL,
    url                 text NOT NULL,
    labels              jsonb NOT NULL DEFAULT '[]',
    external_updated_at timestamptz NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, repository_key, external_id)
);

-- The imported item's human chain (ADR-0035 §5): the authenticated human
-- assigner/decider persisted at assign/decide time, replayed verbatim by
-- every reconciler re-drive — a human-reported item keeps the reporter
-- there (persisted too, so only pre-0005 rows ever use the NULL fallback
-- to the reporter). No FK: iam principals live in another database (the
-- reporter_id precedent).
ALTER TABLE work_items
    ADD COLUMN analysis_initiator_id uuid,
    ADD COLUMN implementation_initiator_id uuid;
