# The standalone stack (ADR-0032, M1b)

One Docker Compose stack running the platform's existing standalone daemons
with authenticated NATS from the first boot: **postgres, nats, seaweedfs,
iam-server, workitems, workflows, launcher, harness, sandbox,
github-connector** — the ten permanent containers of the M1 stage, one
process per container, no host port published. The API gateway is R2 and
the Portal is M2; neither exists here. The bootstrap and the smoke are
transient one-shots, never permanent containers.

## Prerequisites

- Windows + Git Bash + Docker Desktop (the supported local target; the
  sandbox mounts `/var/run/docker.sock` and runs as root — see "Limits").
- `openssl`, `sed`, `curl` (Git Bash ships them), Docker Compose v2.
- About 15 GB of free disk for the first image build.

## Quick start

```sh
bash stack/up.sh      # phased boot: secrets -> infra -> iam -> identities -> daemons -> definitions
bash stack/smoke.sh   # the replayable deployment smoke (ACLs, guards, audit, no-secret-logs)
bash stack/down.sh    # stops the stack, PRESERVES the volumes (never -v)
```

`up.sh` is resumable: every phase is idempotent. Re-running it after an
interruption continues where the stack stands; the bootstrap reuses the
existing principals and API keys instead of duplicating them.

## Layout

- `Dockerfile` — one multi-stage build for all eight images (shared build
  stage, BuildKit cache mounts, `cargo --locked`, non-root runtime except
  the sandbox).
- `compose.yml` — the ten services plus the `bootstrap`/`smoke-*` one-shots
  (compose profiles, started explicitly only).
- `config/*.toml` — the committed, non-secret service configs (binds
  `0.0.0.0` inside the private network; the 12h token TTL is visible in
  `config/iam.toml`).
- `nats/nats-server.conf.template` — the static per-service identities and
  the exact ACL matrix, derived from the daemons' code (see the comments
  in the file).
- `postgres/initdb.sh` — first-boot creation of one user + one database
  per service.
- `bootstrap/machines.json` — the four machine principals (data, baked
  into the bootstrap image).
- `secrets-init.sh` — phase 0: generates `secrets/` ONCE and refuses to
  overwrite it.
- `up.sh` / `down.sh` / `rotate-tokens.sh` / `smoke.sh` — the drivers.
- `smoke/` — the in-container proof scripts.
- `secrets/` — generated, git-ignored, `0700`. **Never commit it.**

## Secrets

`secrets-init.sh` generates, once: the Postgres superuser and per-service
database passwords, the seven per-service NATS passwords, the admin
bootstrap password, the Ed25519 token signing keypair, the S3 credential
pair and the GitHub webhook secret. It renders `secrets/nats-server.conf`
from the committed template and writes one env file per service containing
only what that service needs. The bootstrap state
(`secrets/bootstrap/state.json`, the machine API keys with their ids) is
mounted into no daemon — only the bootstrap one-shot reads it.

When the committed NATS template changes (an ACL fix), re-render the
running config WITHOUT regenerating any secret:

```sh
bash stack/secrets-init.sh --render-nats && docker compose -f stack/compose.yml up -d --force-recreate nats
```

The bootstrap's one-shots (`bootstrap`, `smoke-http`) run as the host user
on native Linux (`STACK_UID`/`STACK_GID`, defaulting to `id -u`/`id -g`,
which the CI also sets explicitly) so a checkout's `0700` secrets dir stays
writable/readable; on MSYS/Git Bash (Docker Desktop) the default uid is
kept because the share maps host files for any container uid. The daemons
never change — only the sandbox runs as root, for the Docker socket.

Optional inputs, never committed and never printed:

- `KIMI_API_KEY` — copied into `secrets/env/harness.env` when set. Only
  the harness ever holds it. When unset, an empty placeholder is written:
  add the key to that file and `docker compose up -d --force-recreate
  harness` before any agent run. No model call happens in R1.
- `AIOVERLOAD_GITHUB_APP_KEY_PATH` — the path of the GitHub App private
  key PEM, copied (never read aloud) to `secrets/github-app.pem`. When
  unset, a throwaway RSA key is generated so the connector boots; it never
  calls GitHub in R1.

Note: `env_file` values are visible via `docker inspect` to anyone with
local Docker access — the local-development posture, not a production one.
The GitHub App key is the exception: it rides a mounted file and a
container entrypoint export, so it stays out of `docker inspect`.

### Machine API keys and the orphan window

The bootstrap persists each machine's API key id beside its plaintext.
When a stored key no longer exchanges, the replacement sequence is: create
the new key, prove it (a token exchange), persist the state, THEN revoke
the old key by id — the machine never stands without a working key, and a
revocation failure is a warning, never a state loss. One window cannot be
closed without a key-listing route (which does not exist, and R1 does not
add one): an interruption BETWEEN the key creation and the state persist
orphans the fresh key — the bootstrap's error names the orphaned key id so
an operator can revoke it, and the on-disk state keeps the previous
(reused-or-refused) key. A key whose id predates the `api_key_id` field
cannot be revoked — it is abandoned, never used again.

## Token TTL and rotation

`config/iam.toml` sets `token.ttl_seconds = 43200` (12h) for THIS local
stack — a deliberate, visible posture that also bounds the local human
admin login. The daemons hold their service tokens statically, so when
they expire:

```sh
bash stack/rotate-tokens.sh
```

re-exchanges the stored machine API keys for fresh tokens (the bootstrap
is idempotent) and recreates the four token-consuming daemons. There is no
token manager; the API-key exchange/refresh follow-up is a recorded gap.

## What the smoke proves

`stack/smoke.sh` is replayable and asserts, against the live stack:

- the ten containers are healthy and publish no host port;
- the seven NATS identities work (each service's own stream answers) and
  are denied everywhere else (another service's stream, a foreign
  subject), with a wrong password refused;
- no daemon can publish COMMANDS to itself (an explicit `deny` over each
  own-domain `.cmd.>` family), while the legitimate cross-service command
  publishes (workitems → execution start, workflows → run stop / action
  invoke) still pass;
- every guarded HTTP face answers 401 anonymously; the four minted service
  tokens verify and are NOT org-admin (403 on iam's admin route); a
  garbage token is 401;
- `story-refinement` and `story-implementation` are published and listed
  through the guarded workflows API;
- iam's audit trail carries a denied decision from every daemon — the
  per-service audit publish proof over the authenticated bus;
- no secret value appears in any container log — a scan over every
  credential-shaped env value (the Ed25519 signing key included), proven
  to bite by a synthetic marker planted in a throwaway container's log;
  git ignores `secrets/`.

## Limits (honest, M1)

- **No gateway, no Portal, no live run.** The gateway (HMAC webhook
  ingress) is R2, the Portal is M2, and the real Kimi/GitHub Story→PR run
  is R3. The webhook ingress of the connector stays inactive (nothing
  routes deliveries to it).
- **SeaweedFS runs without ACL enforcement** (the stock local posture):
  the S3 credentials in the env files are real values the clients sign
  with, but the server does not verify them. The private Compose network
  is the only boundary — this is NOT a production posture.
- **The sandbox runs as root and holds the Docker socket** — it is the
  only service that does (ADR-0032 §5: no `--privileged`, the socket never
  enters another service or an agent). On Docker Desktop the socket is
  root-owned, hence the root user; the local threat (a developer's own
  Docker daemon) is named, not hidden.
- **The 12h token TTL** bounds both the services and the local human
  admin login; rotation is the explicit `rotate-tokens.sh` gesture.
- **NATS monitoring (8222) is unauthenticated** but container-internal
  (no host publish), like every other face.
- **The launcher machine is not an org-admin** (the smoke proves it):
  service-driven runs are owner-gated end to end. The residual gap: a
  human launching directly over the launcher HTTP face owns the
  environment, and the launcher's non-admin teardown token cannot destroy
  it — the sandbox GC (24h) reaps it. The factory path (workflows → NATS
  command face) is service-driven and unaffected.
- **Token/key custody is local files** (`secrets/`, `0700`), not a KMS.

## Destroying the stack

`down.sh` never deletes data. To destroy everything, explicitly:

```sh
docker compose -f stack/compose.yml down --remove-orphans
docker volume rm aioverload-stack_pgdata aioverload-stack_natsdata aioverload-stack_seaweedfsdata
rm -rf stack/secrets   # then: stack/up.sh regenerates from zero
```
