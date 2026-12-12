# The local stack (ADR-0032, M1b + M2; ADR-0038/ADR-0039 M2 cutover)

One Docker Compose stack running the platform's **single control-plane
artifact** with authenticated NATS from the first boot: **postgres, nats,
seaweedfs, `aioverload-app`, `aioverload-harness`** — plus the **API
gateway** (Traefik OSS), the **six permanent containers**.

`aioverload-app` runs both the `api` and `worker` roles in one process with
every hosted module `active` (IAM, launcher, Flow workflows, Factory
workitems, official GitHub connector, sandbox and the presentation-only
Portal). Each domain keeps its own Postgres database, NATS identity/ACLs
and guarded contracts; `app` is the only writer, consumer, reconciler, DBOS
executor and GC/retention owner per domain. The standalone IAM, launcher,
workflows, workitems, sandbox, github-connector and Portal containers are
retired. Only the gateway publishes a host port, loopback-only. The
bootstrap and the smoke are transient one-shots, never permanent containers.

## Prerequisites

- Windows + Git Bash + Docker Desktop (the supported local target; `app`
  mounts `/var/run/docker.sock` and runs as root — see "Limits").
- `openssl`, `sed`, `curl` (Git Bash ships them), Docker Compose v2.
- About 15 GB of free disk for the first image build.

## Quick start

```sh
bash stack/up.sh      # phased boot: secrets -> infra -> app -> identities -> app+harness -> definitions -> gateway
bash stack/smoke.sh   # the replayable deployment smoke (topology, ACLs, guards, workflow, sandbox, Portal, audit, no-secret-logs)
bash stack/down.sh    # stops the stack, PRESERVES the volumes (never -v)
```

`up.sh` is resumable: every phase is idempotent. Re-running it after an
interruption continues where the stack stands; the bootstrap reuses the
existing principals and API keys instead of duplicating them.

### An isolated project (acceptance runs)

Every driver honors `COMPOSE_PROJECT_NAME` (the environment variable
overrides the committed top-level `name: aioverload-stack`): export a
unique project name and the same scripts boot, smoke and stop a fully
isolated stack — its own containers, network and volumes — without
touching the default project's preserved volumes:

```sh
export COMPOSE_PROJECT_NAME=aioverload-r3-$(openssl rand -hex 3)
bash stack/up.sh && bash stack/smoke.sh
```

The container-name proofs of the smoke derive from the same variable, so
the default behavior is byte-identical when it is unset. The one published
port is unchanged (`127.0.0.1:8080`): run one stack at a time. The
workitems live suite reads the same variable for its service-log scan.

## Layout

- `Dockerfile` — one multi-stage build for the three images (`app`,
  `harness`, `bootstrap`; shared build stage, BuildKit cache mounts,
  `cargo --locked`, non-root runtime except `app`).
- `compose.yml` — the six permanent services plus the `bootstrap`/`smoke-*`
  one-shots (compose profiles, started explicitly only).
- `gateway/` — the Traefik static/dynamic configuration, the TLS overlay
  and its certificate document (see "The gateway").
- `config/app.toml` — the committed, non-secret control-plane config (binds
  `0.0.0.0:8960` inside the private network, `api` + `worker`, every module
  `active`, co-located module URLs on `http://127.0.0.1:8960`, harness at
  `http://harness:8910`, the 12h token TTL).
- `config/harness.toml` — the separately deployed harness config (IAM and
  sandbox tools both point at `http://app:8960`).
- `nats/nats-server.conf.template` — the static per-module identities and
  the exact ACL matrix, derived from the modules' code (see the comments
  in the file).
- `postgres/initdb.sh` — first-boot creation of one user + one database
  per domain (`iam`, `sandbox`, `harness`, `launcher`, `connectors`,
  `workflows`, `workitems`).
- `bootstrap/machines.json` — the four machine principals (data, baked
  into the bootstrap image).
- `secrets-init.sh` — phase 0: generates `secrets/` ONCE and refuses to
  overwrite it.
- `up.sh` / `down.sh` / `rotate-tokens.sh` / `smoke.sh` — the drivers.
- `smoke/` — the in-container proof scripts.
- `secrets/` — generated, git-ignored, `0700`. **Never commit it.**

## The boot sequence (`up.sh`)

Because `aioverload-app` is the only HTTP face serving IAM's token
exchange and principal administration, the phased boot is:

1. **Secrets** — `secrets-init.sh` generates synthetic local secrets once.
2. **Images** — `docker compose --profile bootstrap build`.
3. **Infra** — `postgres`, `nats`, `seaweedfs` become healthy.
4. **Control plane (bootstrap)** — `app` starts with placeholder service
   tokens: it migrates all six domain stores, syncs the composite Cedar
   policies, bootstraps the day-one `admin` and serves `/healthz` `200`.
5. **Identities** — the `bootstrap` one-shot calls `http://app:8960` to
   create/reuse the four machine principals, exchange their API keys for
   service tokens (written to `secrets/env/*-service.token.env`), and
   ensure the `artifacts` bucket on SeaweedFS.
6. **App + harness** — `app` is recreated with the minted tokens, then the
   separately deployed `harness` starts.
7. **Definitions** — the `bootstrap` one-shot publishes `story-refinement`
   and `story-implementation` through `http://app:8960` with the admin
   token.
8. **Gateway** — Traefik starts and routes to `http://app:8960`.

## The gateway (ADR-0032 §4)

The gateway is the stack's sole public ingress: **Traefik OSS** (pinned
`traefik:v3.6.25`), configured by static files — no Docker provider, no
socket, no dashboard, no API, no plugin, no custom proxy code. It
publishes the stack's only host port, loopback-only:
`127.0.0.1:8080 -> :8080`. Every router forwards to the single
`aioverload-app` service (`http://app:8960`):

- **The central webhook ingress** is exactly `POST /webhooks/github`. A
  `forwardAuth` middleware (v3.6: `forwardBody: true`,
  `preserveRequestMethod: true`, `maxBodySize: 1048576`,
  `maxResponseBodySize: 1024`) first calls the app's internal
  `POST /webhooks/github/verify` with the raw body; a non-2xx answer (a
  forged or missing HMAC) is returned to the caller and the delivery
  never reaches the app's webhook route. A valid delivery is forwarded
  to `POST /webhooks/github`, which re-verifies the same HMAC before any
  ledger write — defense in depth. `/webhooks/github/verify` itself is
  never routed publicly (404).
- **The fixed API prefixes** forward to the app's hosted module routers:
  `/v0/tokens/exchange`, `/v0/audit`, `/v0/delegations` and
  `/v0/principals` (IAM), `/v0/items` and `/v0/projects` (workitems),
  `/v0/agents` (launcher), `/v0/executions` (workflows) — one segment-aware
  `PathRegexp` (`(/|$)`) keeps the boundary so `/v0/itemsx` is not
  `/v0/items`. The delegation and principals doors ride the gateway so the
  human's assign-to-agent journey and the admin's user management stay on
  the public ingress; IAM's strict-subset rule, the org-admin contracts and
  the Cedar guard stay the only decisions. Authorization and the query
  string ride through untouched: the app's module guards stay the only
  authorization layer, and the gateway holds no credential — the webhook
  secret never enters its container.
- **The Portal routes** (M2): exactly `/` and `/assets/` forward to
  `app-api`'s Portal router — static bytes behind a strict self-only CSP,
  no middleware, no credential anywhere near it. The browser then calls the
  API prefixes above same-origin with the caller's bearer.
- **Everything else is 404**: `/v0/definitions`, `/v0/envs`,
  `/v0/sessions`, `/v0/harnesses`, the app-private composite probes/docs
  (`/healthz`, `/openapi.json`, `/v0/openapi/{module}`), unknown routes,
  and any method other than POST on the webhook path.
- **Limits**: one rate limit per class (webhook 10/s burst 30; API 100/s
  burst 200); request bodies buffered with a 2 MiB cap on the API routes
  (1 MiB at forwardAuth for the webhook); dial 5s and response-header 35s
  timeouts (the 30s webhook budget with margin — the connector's own
  start leg is bounded at 5s); no response write timeout, so SSE and
  artifact Range reads stream unbuffered. Responses are never buffered;
  redirects are proxied, never followed.
- **Logs**: the access log drops every header (`defaultmode: drop`) — no
  Authorization, no signature, no cookie — and bodies are never logged.

### TLS (opt-in)

The default stack is plain HTTP on the loopback. To terminate TLS on the
gateway with your own certificate:

```sh
# cert.pem (full chain) and key.pem in a directory OUTSIDE the committed
# tree — stack/secrets/tls works (git-ignored)
AIOVERLOAD_TLS_DIR=/path/to/tls \
  docker compose -f compose.yml -f gateway/compose.tls.yml up -d gateway
```

The overlay adds a loopback-only `127.0.0.1:8443` entrypoint with TLS on
by default for every router; the HTTP entrypoint stays. There is no
second proxy and no production claim: this is the local-development
posture, and the certificate never enters the committed tree.

## Secrets

`secrets-init.sh` generates, once: the Postgres superuser and per-domain
database passwords, the seven NATS passwords (`iam`, `sandbox`, `harness`,
`launcher`, `workflows`, `workitems`, `github-connector`), the admin
bootstrap password, the Ed25519 token signing keypair, the S3 credential
pair and the GitHub webhook secret. It renders `secrets/nats-server.conf`
from the committed template and writes three env files:

- `secrets/env/iam.env` — the IAM database, NATS identity, token signing
  keypair and day-one admin password;
- `secrets/env/app.env` — the five hosted domain modules (sandbox,
  launcher, workflows, workitems, github-connector), each with its own
  database URL, NATS user/password, guard public key and S3/webhook
  settings;
- `secrets/env/harness.env` — the separately deployed harness only (its own
  database, NATS identity, guard public key, S3 credentials and
  `KIMI_API_KEY`).

The bootstrap state (`secrets/bootstrap/state.json`, the machine API keys
with their ids) is mounted into no daemon — only the bootstrap one-shot
reads it. The minted service tokens land in
`secrets/env/{workitems-service,workflows-service,github-connector-service,launcher-service}.token.env`,
mounted only on `app`.

The local admin login name lives in `secrets/bootstrap/admin-username`
(written as `admin` at generation): the bootstrap and the smoke read it, so
a rotated local admin keeps the tooling working — update the file when you
rotate the local admin. The readers default to `admin` when the file is
absent.

When the committed NATS template changes (an ACL fix), re-render the
running config WITHOUT regenerating any secret:

```sh
bash stack/secrets-init.sh --render-nats && docker compose -f stack/compose.yml up -d --force-recreate nats
```

The bootstrap's one-shots (`bootstrap`, `smoke-http`) run as the host user
on native Linux (`STACK_UID`/`STACK_GID`, defaulting to `id -u`/`id -g`,
which the CI also sets explicitly) so a checkout's `0700` secrets dir stays
writable/readable; on MSYS/Git Bash (Docker Desktop) the default uid is
kept because the share maps host files for any container uid. Only `app`
runs as root (for the Docker socket); `harness` runs as `aioverload`.

Optional inputs, never committed and never printed:

- `KIMI_API_KEY` — copied into `secrets/env/harness.env` when set. Only
  the harness ever holds it. When unset, an empty placeholder is written:
  add the key to that file and `docker compose up -d --force-recreate
  harness` before any agent run. No model call happens in the deployment
  smoke.
- `AIOVERLOAD_GITHUB_APP_KEY_PATH` — the path of the GitHub App private
  key PEM, copied (never read aloud) to `secrets/github-app.pem`. When
  unset, a throwaway RSA key is generated so the connector module boots; it
  never calls GitHub in the deployment smoke.

Note: `env_file` values are visible via `docker inspect` to anyone with
local Docker access — the local-development posture, not a production one.
The GitHub App key is the exception: it rides a mounted file and a
container entrypoint export on `app`, so it stays out of `docker inspect`.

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

### The admin's delegation scopes

`bootstrap/machines.json` also declares `admin_scopes`
(`events.agent` + `events.run`): the identities phase grants them to the
day-one admin idempotently. iam's strict-subset rule refuses a delegation
from a principal holding no scopes, and IAM's bootstrap grants the
org-admin role alone — without this grant the human's assign-to-agent
journey (the factory path) cannot start. The smoke proves the grant.

## Token TTL and rotation

`config/app.toml` sets `iam.token.ttl_seconds = 43200` (12h) for THIS local
stack — a deliberate, visible posture that also bounds the local human
admin login. The services hold their service tokens statically, so when
they expire:

```sh
bash stack/rotate-tokens.sh
```

re-exchanges the stored machine API keys for fresh tokens through
`http://app:8960` (the bootstrap is idempotent) and recreates `app`. There
is no token manager; the API-key exchange/refresh follow-up is a recorded
gap.

## What the smoke proves

`stack/smoke.sh` is replayable and asserts, against the live stack:

- the **six** permanent containers are healthy and **zero** standalone
  daemon or Portal containers exist; exactly one host port is published,
  loopback-only (the gateway's `127.0.0.1:8080`);
- the seven NATS identities work (each module's own stream answers) and
  are denied everywhere else (another module's stream, a foreign subject),
  with a wrong password refused;
- no module can publish COMMANDS to itself (an explicit `deny` over each
  own-domain `.cmd.>` family); co-located `workitems → Flow` rides the
  app's in-process guarded `LocalFlowCommands` port, so the `workitems`
  NATS identity is **denied** both publishing an execution start and
  subscribing execution replies, while workflows → run stop / action invoke,
  workitems → its action outcome and github-connector → `import_external`
  still pass;
- the app-owned composite `GET /healthz` (`{"status":"ok"}`),
  `GET /openapi.json` (covering every module's paths) and
  `GET /v0/openapi/{iam,launcher,workflows,workitems,sandbox,connectors}`
  answer `200` on the private face (`/v0/openapi/not-a-module` is `404`);
- every guarded HTTP face on `app` and `harness` answers `401` anonymously;
  the four minted service tokens verify and are NOT org-admin (`403` on
  IAM's admin route); a garbage token is `401`;
- `story-refinement` and `story-implementation` are published and listed
  through the app's guarded workflows API;
- **real admin vs outsider behavior**: an admin-created project/Epic/Story
  is readable by the admin and refused (`403`) to a disposable outsider on
  item read, project read, transition, definition publish, sandbox exec and
  sandbox destroy, with zero state change and denials audited;
- **real workflow execution on the app's DBOS executor**: a published
  approval workflow waits on its human gate, refuses the outsider (`403`),
  accepts the assigned approver and reaches `completed` with the `gate`
  step `approved`; a second execution is cancelled by its owner to
  `cancelled`;
- **real Docker sandbox lifecycle through `app`**: create (`201`), owner-gated
  NDJSON `exec` (stdout + exit code 0), workspace file copy in/out with
  exact byte round-trip, destroy (`204`), re-read `404`, and host-side
  verification that the exact container, network and volume are gone;
- **harness path**: `harness` is healthy, denies anonymous (`401`) and
  outsider (`403`) session reads, and accepts the app's org-admin token
  (backed by `http://app:8960` IAM) to a `404` unknown-session read;
- iam's audit trail carries a denied decision from every module — the
  per-module audit publish proof over the authenticated bus;
- the gateway: an anonymous read via the gateway is a `401` and lands in
  the audit trail; the admin exchange and an authenticated read ride the
  gateway; `/v0/definitions`, `/v0/envs`, `/v0/sessions`, `/v0/harnesses`,
  `/webhooks/github/verify`, `/healthz`, `/openapi.json`,
  `/v0/openapi/iam` and unknown routes are `404`; an anonymous
  `POST /v0/delegations` is a `401`; a forged webhook delivery is a `401`
  at forwardAuth and its delivery id never appears in the app logs; a
  signed ping acks `200` with no execution started;
- the Portal served by `app-api`: `/` serves the page with the strict
  self-only CSP, the three assets serve, unknown portal paths are `404`,
  the anonymous API guards stay intact beside the portal routes, `app`
  alone mounts the Docker socket (keeping the App PEM out of `docker
  inspect`), and `harness` runs non-root with no socket and no other
  domain's credentials;
- no secret value appears in any container log — a scan over every
  credential-shaped env value (the Ed25519 signing key included), proven
  to bite by a synthetic marker planted in a throwaway container's log,
  plus synthetic signature/bearer probes proving the gateway's access log
  drops headers; git ignores `secrets/`.

## The Portal (M2)

The Portal (`crates/aioverload-portal`) is a presentation-only router
served by `app-api` (ADR-0032 §1, ADR-0038): its compiled-in assets —
vanilla HTML/CSS/JS, no framework, no npm, no build step — are served with
a strict self-only CSP, and everything else under its routes is `404`. It
opens **no database, no NATS, no object store, no token and no
authorization logic of its own**: the browser holds the session token in
the tab's `sessionStorage` and calls the guarded API prefixes same-origin
through the gateway with the caller's bearer — the app's module IAM guards
stay the only authorization layer.

Open `http://127.0.0.1:8080/` once the stack is up. The UI covers the
first journey: sign in (`POST /v0/tokens/exchange`), projects and
repository registration by catalog key, Epics and Stories with acceptance
criteria, the delegation→assign couple, approve/reject (the review comment
enforced when the contract requires it)/cancel/mark-done, ticket activity,
attempts, runs, artifact downloads with the bearer, and a bounded poll of
the run output. Its honest limits:

- the token rides `sessionStorage` — it survives a tab reload, dies with
  the tab, and a successful XSS could read it (the strict CSP and the
  textContent-only rendering are the mitigation); this is the local
  loopback posture, NOT a production session story;
- the run output framing is the launcher's current non-standard one
  (`text/event-stream` with one raw JSON event per blank-line-separated
  chunk, no `data:` prefix); the UI polls it with a bounded read and does
  NOT "fix" the framing — that is a recorded follow-up;
- action visibility mirrors the status machines for ergonomics only —
  every refusal of the domain (400/403) is surfaced, never worked around;
- no production claim: plain HTTP on the loopback, no TLS of its own.

The client-side unit tests run with `node --test
crates/aioverload-portal/tests-js/` (node:test only, no dependency; the CI
stack job runs them on the Node-equipped runner).

### A local test human for the Portal (browser recipes)

Browser recipes sign in as a dedicated NON-admin human — never as the
bootstrap admin. Create it once (Git Bash, from `stack/`; the admin
credential is read from the git-ignored secrets and never printed):

```sh
cd stack
ADMIN_USERNAME=$(cat secrets/bootstrap/admin-username 2>/dev/null || echo admin)
export IAM_TOKEN=$(curl -s -X POST http://127.0.0.1:8080/v0/tokens/exchange \
  -H 'content-type: application/json' \
  -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$(cat secrets/bootstrap/admin-password)\"}" \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
# -e IAM_TOKEN forwards the EXPORTED variable WITHOUT putting it on a
# command line (an unexported shell variable would not reach the container)
docker compose -f compose.yml run --rm -e IAM_TOKEN bootstrap \
  --server-url http://app:8960 \
  principals-create --kind human --name portal-tester \
  --password 'portal-m2-local-only-disposable' \
  --scopes events.agent,events.run
```

The password is synthetic and disposable BY DESIGN — it protects nothing
but a throwaway local account on the loopback stack; rotate it like any
local secret if the stack ever faces more than your machine. The account
is NOT an org-admin: it owns what it creates, and the
`events.agent,events.run` scopes (the same pair the bootstrap grants the
day-one admin) are what iam's strict-subset rule needs for the
delegation→assign journey. Re-running the create answers a conflict once
the name is taken — the account is then simply re-enabled (below).

Disable it (e.g. before handing the machine over) and re-enable it — the
CLI has no disable/enable subcommand yet, so these ride the existing
guarded routes from inside the `app` container:

```sh
cd stack
ADMIN_USERNAME=$(cat secrets/bootstrap/admin-username 2>/dev/null || echo admin)
export IAM_TOKEN=$(curl -s -X POST http://127.0.0.1:8080/v0/tokens/exchange \
  -H 'content-type: application/json' \
  -d "{\"username\":\"$ADMIN_USERNAME\",\"password\":\"$(cat secrets/bootstrap/admin-password)\"}" \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
TESTER_ID=$(docker compose -f compose.yml exec -T app \
  curl -s -H "Authorization: Bearer $IAM_TOKEN" http://127.0.0.1:8960/v0/principals \
  | sed -n 's/.*"id":"\([^"]*\)","kind":"human","name":"portal-tester".*/\1/p')
docker compose -f compose.yml exec -T app \
  curl -s -X POST -H "Authorization: Bearer $IAM_TOKEN" \
  "http://127.0.0.1:8960/v0/principals/$TESTER_ID/disable"   # or /enable
```

A disabled `portal-tester` fails the exchange with a 403 (its tokens die
with the TTL); enable restores it. Neither command touches the real admin.

## The live stack smoke (M1-live R3, M3 acceptance)

`crates/aioverload-workitems/tests/stack_live.rs` drives the scoped live
acceptance against the running Compose stack — never an in-process stack —
with every platform call riding the gateway (`http://127.0.0.1:8080`). Five
`#[ignore]`d scenarios, serialized on one in-process lock (they share the
one allowlisted repository; a concurrent merge would move `main` under
another scenario's pinned-base assertions):

1. **Happy path + unauthorized denial** — admin exchange via the gateway,
   the delegation, the project and the allowlisted repository registration,
   the Epic/Story, the assignment, the real Kimi proposal, the human
   approval, the isolated implementation run (inspected live), exactly ONE
   pull request on `AIOverload-io/factory-smoke`, the full verification
   (PR, diff, base, parent, artifacts, activity, audit), the manual merge
   of ONLY that PR, the Story `done`. Then, with NO new model run: an
   outsider human (created by the admin through the gateway's principals
   door) is refused (403) on the Story's item, execution, run, artifact and
   output — no effect, the denials audited — while the admin/initiator
   keeps access (the initiator-visibility members arm plus the org-admin
   role). Zero residual environment.
2. **Review feedback, second attempt** — a first PR verified and LEFT OPEN,
   an empty/whitespace reject refused (HTTP 400) without starting anything,
   a concrete reject starting a SECOND attempt (new seq, new execution, new
   deterministic branch), exactly one NEW PR, the first PR byte-untouched,
   only the second merged, the Story `done`, zero residual environment.
3. **In-flight cancel** — the story cancelled the moment its exact
   implement run records its environment: the execution ends `cancelled`,
   the run stops, the exact environment disappears, NO branch and NO PR
   ever appear, the chain settles exactly once (`cancel_settled`, no
   `cancel_failed`), the story never resurrects, zero residual environment.
4. **Empty change-set** — the intentional no-op: a REAL PR whose head tree
   equals the base tree (a visible zero-file diff), `main`'s tree unchanged
   by the merge, the empty change-set artifact read back, only that PR
   merged, the Story `done`, zero residual environment.
5. **External issue import (ADR-0035/ADR-0036 R3)** — a REAL GitHub issue
   on the allowlisted repository travels the real App webhook delivery
   (through an operator-run tunnel to the gateway — the signed-ping proof
   of the deployment smoke is not enough here) and lands as ONE
   deterministic import Epic + ready Story, the machine reporter, the
   external reference matching the issue's id/number/url. A disposable
   NON-ADMIN project member reads it through the project list and the item
   detail (the members arm), assigns it with their OWN delegation, follows
   the refinement execution/run as the persisted initiator, approves,
   follows the implementation run/artifacts/output, gets exactly ONE real
   Kimi PR (head/base/parent/diff/marker verified), merges ONLY that PR
   manually and marks the Story done. A real external edit after a safe
   timestamp margin moves only the imported fields — no internal reset —
   and the issue stays OPEN (no auto-close), with no second PR and no
   platform merge. The outsider is denied on every face and audited; the
   disposable principals are disabled afterwards.

> **Ordering note (scenario 5).** The import intentionally refuses an
> ambiguous repository-key mapping (ADR-0035 §4): run
> `live_stack_external_issue_import` on a FRESH stack — before scenarios
> 1–4, which each register the `smoke` key on a new project — or after
> removing the extra `smoke` registrations, so exactly one active project
> carries the key when the issue is created.

Prerequisites:

- the stack is up and the deployment smoke is green (`bash stack/up.sh &&
  bash stack/smoke.sh`);
- `secrets/env/harness.env` carries the real `KIMI_API_KEY` and
  `secrets/github-app.pem` the real App private key (the App
  `6130437` / installation `190790268`, catalogued to
  `AIOverload-io/factory-smoke` base `main` only). Restore them WITHOUT
  printing them, e.g. from Git Bash:
  `powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('KIMI_API_KEY','User')"`
  written into the harness env file, and
  `cp /c/Users/<you>/Downloads/<app>.private-key.pem secrets/github-app.pem`,
  then `docker compose -f stack/compose.yml up -d --force-recreate app harness`;
- the `gh` CLI is authenticated (the verification/merge leg — its token is
  never read, and no pull request but the scenario's own is ever touched);
- the local admin is the one `secrets/bootstrap/admin-username` names (the
  bootstrap granted it the delegation scopes — the retired `admin` login is
  not used);
- scenario 5 only: the GitHub App's webhook is ACTIVE and points at a live
  tunnel to this stack's gateway (an operator gesture — the scenario
  creates a real issue and waits for the real delivery; without the
  webhook the import wait times out naming exactly that), and
  `COMPOSE_PROJECT_NAME` exported when the stack runs as an isolated
  project (the service-log scan derives its container prefix from it).

Run them (opt-in, `#[ignore]`d — never in CI):

```sh
# the whole suite, serialized on the lock
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture
# or one scenario at a time
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture live_stack_story_to_pull_request
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture live_stack_review_feedback_second_attempt
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture live_stack_cancel_mid_implementation
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture live_stack_empty_change_set
cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture live_stack_external_issue_import
```

What the suite proves, beyond the deployment smoke: the human delegation
door and the admin's principals door through the gateway; the
assignment/delegation validation; the real model's proposal and the human
approval; the agent environment's isolation while a run is live (no Docker
socket, no privilege, an internal network, none of the known credentials in
its env); exactly one PR per attempt on the deterministic branch with the
pinned base, the parent commit and the exact diff (one line, or zero files
for the no-op); the run record, the change-set artifact (a Range read
included) and the output stream through the gateway; the allows AND the
outsider's denials in the audit trail through the gateway; the review
loop's second attempt with the first PR untouched; the in-flight cancel's
exact teardown; the merge of ONLY the scenario's own PR (the verified head
SHA is the precondition) and the Story `done`; the service logs free of
every known credential; zero residual environment after each scenario (the
exact names are gone, no container carries a run id). A backup cleanup
bounds any failure to the exact resources the test created (run stop, story
cancel, the exact environment names) — never a global prune, and nothing on
GitHub is ever deleted.

Limits (honest): the webhook-triggered journey (a real GitHub delivery
tunneled to the loopback) is covered ONLY by scenario 5, and only while an
operator keeps a tunnel and the App webhook active — the deployment smoke's
signed ping stays the always-on webhook proof, and scenarios 1–4 drive the
direct Story path. The Portal's browser-level acceptance is a separate
recipe (the deployment smoke proves its HTTP surface; scenario 5 asserts
the external-reference DATA the Portal renders, the rendering itself is
unit-tested client-side and stays a manual browser recipe).

## Limits (honest, M1+M2)

- **The Portal is presentation-only and local**: no database, no NATS, no
  credential of its own, no authorization logic — and no production claim.
  Its token rides the tab's `sessionStorage` (XSS-readable in principle;
  the strict CSP and textContent-only rendering are the mitigation), its
  run-output read is a bounded poll of the launcher's non-standard
  JSON-per-blank-line framing (not "fixed" here), and the real Kimi/GitHub
  Story→PR happy path stays the opt-in live smoke (R3 / M2b). The gateway
  routes the connector's webhook ingress, but no GitHub App points at the
  loopback — deliveries arrive only when an operator tunnels one in, and
  the deployment smoke itself never calls GitHub or a model.
- **The gateway is the local-development posture**: plain HTTP on the
  loopback by default (TLS is the opt-in overlay above), static
  credentials nowhere near it, and no production claim.
- **SSE and artifact Range streaming through the gateway** is a
  config-level property (no response write timeout, no response
  buffering); the live traversal proof is the live smoke's (a Range read
  and the SSE output head of a real run).
- **SeaweedFS runs without ACL enforcement** (the stock local posture):
  the S3 credentials in the env files are real values the clients sign
  with, but the server does not verify them. The private Compose network
  is the only boundary — this is NOT a production posture.
- **The app runs as root and holds the Docker socket** — it is the only
  container that does (ADR-0038 §4: no `--privileged`, the socket never
  enters `harness` or an agent). On Docker Desktop the socket is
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
  it — the sandbox GC (24h) reaps it. The factory path (workflows →
  launcher command face) is service-driven and unaffected.
- **Token/key custody is local files** (`secrets/`, `0700`), not a KMS.
- **Single-owner local posture, no HA claim**: one `app` process owns every
  domain. Active-active HA (per-run leases/fencing, cross-replica replay,
  transactional outbox, concurrent recovery) is M3+ work, not claimed here.

## Destroying the stack

`down.sh` never deletes data. To destroy everything, explicitly:

```sh
docker compose -f stack/compose.yml down --remove-orphans
docker volume rm aioverload-stack_pgdata aioverload-stack_natsdata aioverload-stack_seaweedfsdata
rm -rf stack/secrets   # then: stack/up.sh regenerates from zero
```
