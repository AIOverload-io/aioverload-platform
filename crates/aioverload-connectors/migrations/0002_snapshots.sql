-- The content-addressed snapshot tracking of ADR-0027 §5: one row per
-- stored snapshot, so a purge decision has an auditable record with a
-- retention class — a bucket listing alone cannot distinguish "old and
-- unused" from "old and load-bearing" (the launcher's seed download does
-- not refresh the object metadata). 0001 is never edited.
CREATE TABLE github_snapshots (
    sha256          text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    key             text NOT NULL UNIQUE,     -- connectors/github/snapshots/<sha256>.tar.gz
    size_bytes      bigint NOT NULL,
    retention_class text NOT NULL DEFAULT 'snapshot',
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz,              -- set when retention is enabled
    deleted_at      timestamptz
);
CREATE INDEX github_snapshots_expiry_idx ON github_snapshots (expires_at)
    WHERE expires_at IS NOT NULL AND deleted_at IS NULL;
