-- The least-privilege service role for reading delegation metadata through
-- the EXISTING introspection route (ADR-0025 amendment): a service that
-- validates assignments (workitems) may read any delegation's parties, scopes
-- and state — never an org-admin, never a write. Granted to the workitems
-- service principal so its NATS-face assignment can introspect.
INSERT INTO roles (name, description) VALUES
    ('delegation-reader', 'Read delegation metadata through the introspection route (assignment validation) — never an org-admin');
