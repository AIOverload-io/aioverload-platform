-- ADR-0021: the deployment-credential bindings — public metadata only.
-- Never a seed, a JWT or an API key here: the stable user nkey seed lives
-- with the deployment (bridge memory only), user JWTs are re-minted from the
-- stored public key, and the D2 agent API key is an ordinary api_keys row
-- (argon2id hash only).

CREATE TABLE deployment_credentials (
    deployment_id      uuid PRIMARY KEY,
    owner_id           uuid NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    shape              text NOT NULL CHECK (shape IN ('d1', 'd2')),
    -- d2 only: the delegation the agent identity derives from, and the agent.
    delegation_id      uuid REFERENCES delegations (id) ON DELETE SET NULL,
    agent_id           uuid REFERENCES principals (id) ON DELETE SET NULL,
    -- d2 only: the harness session coordinate the subjects are computed from.
    session_id         uuid,
    -- The stable user nkey public key (the user JWT subject).
    user_public_key    text NOT NULL UNIQUE,
    -- The exact server-computed subject allow lists of the minted user JWTs.
    publish_subjects   text[] NOT NULL,
    subscribe_subjects text[] NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    -- The exp of the last minted user JWT: a revocation entry may be pruned
    -- from the rebuilt account JWT only once this has passed (ADR-0021 §5).
    expires_at         timestamptz NOT NULL,
    revoked_at         timestamptz,
    CHECK ((shape = 'd2') = (delegation_id IS NOT NULL)),
    CHECK ((shape = 'd2') = (agent_id IS NOT NULL))
);

CREATE INDEX deployment_credentials_revoked_idx
    ON deployment_credentials (revoked_at) WHERE revoked_at IS NOT NULL;

-- The least-privilege service role for NATS-originated provisioning: it may
-- provision and revoke deployment credentials for owners it names — never an
-- org-admin (the ADR-0021 service-path refinement).
INSERT INTO roles (name, description) VALUES
    ('deployment-provisioner', 'Provision and revoke per-deployment NATS credentials for named owners (the launcher service path) — never an org-admin');
