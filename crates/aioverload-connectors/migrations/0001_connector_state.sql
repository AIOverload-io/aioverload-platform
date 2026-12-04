-- aioverload-connectors own state (ADR-0023 §5, ADR-0022 §5/§6/§10): the
-- webhook delivery ledger (audit and fast path — never a gate) and the
-- connector command journal (the connector's own idempotence authority).
-- Exactly two tables; no effects table, no connector registry table.

-- Every verified delivery, recorded for audit and as the redelivery fast
-- path. Only a terminal `started` or `ignored` row may short-circuit an
-- ack; an absent, `pending` or `failed` row always re-drives the idempotent
-- start, so the ledger can never drop an incomplete redelivery.
CREATE TABLE webhook_deliveries (
    delivery_id     text NOT NULL PRIMARY KEY,
    event           text NOT NULL,
    action          text,
    installation_id bigint,
    repository_id   bigint,
    repository      text,
    status          text NOT NULL,
    execution_id    text,
    job_id          uuid,
    error           text,
    received_at     timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- The connector command guard's idempotence journal: the only authority on
-- whether an action command executes (ADR-0016, ADR-0022 §6). Separate from
-- the orchestrator's journal — the connector is its own idempotence
-- authority. `outcome_subject` lets a guard-level replay republish the
-- recorded outcome event on the effects stream.
CREATE TABLE connector_command_journal (
    command_id      uuid NOT NULL PRIMARY KEY,
    status          text NOT NULL,
    outcome         bytea,
    outcome_subject text,
    reserved_at     timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz
);
