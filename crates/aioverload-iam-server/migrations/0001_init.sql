-- The IAM store: principals, roles, scopes, API keys, delegations, audit and
-- the Cedar policy data. SQL-first: this file is the schema's source of truth;
-- queries live in server/queries/*.sql and are compile-time checked by sqlx.

CREATE TABLE principals (
    id            uuid PRIMARY KEY,
    kind          text NOT NULL CHECK (kind IN ('human', 'machine', 'agent')),
    name          text NOT NULL UNIQUE,
    disabled      boolean NOT NULL DEFAULT false,
    -- humans: the argon2id PHC string of the local password
    password_hash text,
    -- agents: the principal they act on behalf of
    delegator_id  uuid REFERENCES principals (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    name        text PRIMARY KEY,
    description text NOT NULL DEFAULT ''
);

CREATE TABLE principal_roles (
    principal_id uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    role         text NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
    granted_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, role)
);

CREATE TABLE scopes (
    name        text PRIMARY KEY,
    description text NOT NULL DEFAULT ''
);

CREATE TABLE principal_scopes (
    principal_id uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    scope        text NOT NULL REFERENCES scopes (name) ON DELETE CASCADE,
    granted_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, scope)
);

-- The NATS subjects a scope grants; transport permissions derive from IAM.
CREATE TABLE scope_subjects (
    scope     text NOT NULL REFERENCES scopes (name) ON DELETE CASCADE,
    subject   text NOT NULL,
    direction text NOT NULL DEFAULT 'publish' CHECK (direction IN ('publish', 'subscribe')),
    PRIMARY KEY (scope, subject, direction)
);

CREATE TABLE api_keys (
    id          uuid PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    name        text NOT NULL,
    -- argon2id PHC string; the plaintext exists exactly once, at creation
    hash        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at  timestamptz
);

CREATE TABLE delegations (
    id          uuid PRIMARY KEY,
    agent_id    uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    delegator_id uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    -- the strictly smaller subset granted to the agent
    scopes      text[] NOT NULL,
    issued_at   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz
);

CREATE INDEX delegations_agent_idx ON delegations (agent_id);
CREATE INDEX delegations_delegator_idx ON delegations (delegator_id);

CREATE TABLE audit_events (
    id           uuid PRIMARY KEY,
    occurred_at  timestamptz NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('allow', 'deny', 'delegated', 'revoked')),
    action       text NOT NULL,
    resource     text NOT NULL,
    principal_id uuid,
    reason       text,
    source       text NOT NULL,
    context      jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_events_time_idx ON audit_events (occurred_at DESC);
CREATE INDEX audit_events_principal_idx ON audit_events (principal_id);

-- The Cedar schema, generated from the route contracts, as data.
CREATE TABLE cedar_schema (
    id         integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    schema     jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Cedar policies as data: generated from route contracts, or written by hand.
CREATE TABLE cedar_policies (
    id          text PRIMARY KEY,
    policy_text text NOT NULL,
    generated   boolean NOT NULL DEFAULT false,
    enabled     boolean NOT NULL DEFAULT true,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Seed data: roles, scopes and the scope-to-NATS-subject mapping.
INSERT INTO roles (name, description) VALUES
    ('org-admin', 'Full administrative authority over the platform'),
    ('operator', 'Day-to-day operations, no IAM administration'),
    ('service', 'A machine service account');

INSERT INTO scopes (name, description) VALUES
    -- events.audit is administrative and tightly held: the audit trail trusts
    -- what publishers put on iam.v0.audit.*, so any holder can forge events
    -- into the shared trail. Granting it is an admin-only sanctioned risk.
    ('events.audit', 'Publish platform audit events on iam.v0.audit.* — administrative, tightly held'),
    ('events.sandbox', 'Publish and subscribe sandbox lifecycle events'),
    ('events.agent', 'Publish agent lifecycle events'),
    ('events.session', 'Publish session lifecycle events'),
    ('events.run', 'Publish run lifecycle events');

INSERT INTO scope_subjects (scope, subject, direction) VALUES
    ('events.audit', 'iam.v0.audit.>', 'publish'),
    ('events.audit', 'iam.v0.audit.>', 'subscribe'),
    ('events.sandbox', 'sandbox.v0.>', 'publish'),
    ('events.sandbox', 'sandbox.v0.>', 'subscribe'),
    ('events.agent', 'agent.v0.>', 'publish'),
    ('events.agent', 'agent.v0.>', 'subscribe'),
    ('events.session', 'session.v0.>', 'publish'),
    ('events.session', 'session.v0.>', 'subscribe'),
    ('events.run', 'run.v0.>', 'publish'),
    ('events.run', 'run.v0.>', 'subscribe');
