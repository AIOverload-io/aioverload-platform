-- Reliable post-commit publication and single-executor scheduled jobs (ADR-0039 §4, M3b).
-- The outbox lives in aioverload-connectors's own store: state changes and their non-secret
-- event rows commit in the SAME transaction. Worker relays lease unpublished
-- rows with FOR UPDATE SKIP LOCKED, await JetStream PublishAck with
-- Nats-Msg-Id = id, then mark published here (at-least-once, never exactly-once).
CREATE TABLE connector_outbox (
    id uuid PRIMARY KEY,
    subject text NOT NULL,
    envelope jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    owner_replica_id text,
    claim_id uuid,
    lease_until timestamptz,
    attempts integer NOT NULL DEFAULT 0
);

CREATE INDEX connector_outbox_pending_idx ON connector_outbox (created_at, id)
    WHERE published_at IS NULL;

-- Single-executor-per-tick leases for this domain's GC/retention/reconciler
-- loops: one row per (job_name, deterministic tick_id). A completed tick can
-- never be claimed or completed twice; an expired or released failed tick can.
CREATE TABLE connector_scheduled_ticks (
    job_name text NOT NULL,
    tick_id bigint NOT NULL,
    owner_replica_id text NOT NULL,
    lease_until timestamptz NOT NULL,
    completed_at timestamptz,
    attempts integer NOT NULL DEFAULT 1,
    PRIMARY KEY (job_name, tick_id)
);
