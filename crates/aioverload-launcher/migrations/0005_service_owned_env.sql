-- Who owns the run's environment: the launcher's service principal (a
-- service-driven, NATS-face launch) or the launching caller (an HTTP-face
-- launch). The teardown picks its leg from it: a service-owned environment
-- is destroyed over the NATS command face with the service's own proof
-- (the owner — no org-admin), a caller-owned one over HTTP with the
-- org-admin bearer (the command face's org-admin arm is inert: proofs
-- carry no roles).
ALTER TABLE runs ADD COLUMN service_owned_env boolean NOT NULL DEFAULT false;
