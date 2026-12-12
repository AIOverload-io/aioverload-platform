# aioverload-connectors

Vendor-boundary connectors for the AiOverload platform (ADR-0023): a
vendor-neutral library plus official vendor modules hosted **in process** by
[`aioverload-app`](../aioverload-app) (community/untrusted connectors stay
out of process over guarded HTTP/NATS contracts). Connectors are vendor
adapters, not orchestration — they speak only the guarded, journaled NATS
action wire of aioverload-events. A connector never imports the
orchestrator or its engine, and no agent ever sees a connector credential.

The first vendor is **GitHub**: external issues are imported one way into
the WorkItem world (ADR-0035 §6, ADR-0036) — on a catalog repository that
opts in (`import_issues`, default false), the `issues.opened` / `edited` /
`closed` / `reopened` events drive the guarded workitems `import_external`
command after a bounded JetStream PublishAck — the 202 means "durably
accepted", never "imported". The legacy `issues.labeled[triage_label]`
workflow-starting trigger is removed (ADR-0036): a labeled delivery is an
ordinary ignored 202, and re-drive lives in the WorkItem world's
assignment/reconciler paths, never in a GitHub label.

## Layout

One crate, no plugin machinery:

- `src/ingress.rs` — the public webhook boundary's neutral half: raw-body
  HMAC-SHA256, constant-time, 1 MiB, and the response vocabulary.
- `src/store.rs` — the delivery ledger (audit and fast path, **never a
  gate**) and the connector command journal (its own idempotence
  authority), exactly two tables (`migrations/0001`).
- `src/import.rs` — the durable import client (ADR-0035 §6): the guarded
  journaled `import_external` command, the bounded PublishAck before the
  202, never a business-reply wait.
- `src/consumer.rs` — the guarded action consumer: the hold/lease/ack_wait
  budget, the outcome publish and replay.
- `src/guard.rs` — the iam/events guard adapters (proof, delegation, Cedar,
  audit, minting).
- `src/ids.rs` — the deterministic UUIDv5 derivations (the
  workitems-mirrored external-item id and the import envelope id).
- `src/config.rs` — the redacted-secret configuration helper.
- `src/github/` — the GitHub vendor module: the committed ConnectorManifest
  (`contracts/github/manifest.json`), the `GITHUB_CONNECTOR_` configuration,
  the App API client (RS256 App JWT, installation tokens, marker search,
  comment create), the import trigger family's payload mapping, and the
  `issue.comment` action.
- `src/bootstrap.rs` — the reusable `GithubConnectorModule` assembly and
  worker lifecycle hosted by `aioverload-app`.

Adding an official vendor = one module + one manifest hosted by the app,
with zero neutral-library change.

## Safety rules (ADR-0022 C1–C8, unchanged)

- GitHub App installation tokens, never a PAT; permissions **Issues: write**
  only; in-memory cache with a re-mint margin.
- HMAC-SHA256 over the raw body, constant-time, 1 MiB cap, GitHub's official
  test vector committed. GitHub does **not** automatically redeliver after a
  502/timeout — re-delivery is manual (UI/API) or a new family event.
- Exactly one trigger family (ADR-0035 §6, ADR-0036): the import family
  starts no workflow — `issues.opened` / `edited` / `closed` / `reopened`
  on an opted-in catalog repository map to the guarded workitems import
  command; `labeled` / `unlabeled` and every other delivery are ignored, so
  a label-only change drifts the imported labels until the next family
  event (documented, accepted).
- The delivery ledger is audit and fast path, never a gate. The import path
  carries the `accepted` terminal state (the PublishAck arrived) and one
  scoped exception to the write-failure rule: an uncatalogued repository's
  `failed` mark MUST land before its 202 — a ledger-write failure there is
  a retryable 502, never an unaudited false success.
- Bounded hold ≤ 30 s, journal lease 45 s, `ack_wait` 60 s; long retry
  belongs to step attempts, never the handler.
- Invisible-marker comment dedup (`<!-- aioverload:effect:<seid> -->`), the
  300-newest-comments shortcut honestly recorded; body ≤ 65,536.
- The `ConnectorAction` contract (any verified publisher, deliberate) with
  confinement by exact per-service NATS ACLs and the connector subject
  segment; the import command's subject is exactly
  `workitems.v0.item.*.cmd.import_external` in the stack ACLs — and the
  connector identity can no longer publish an execution start at all (the
  triage-only grants are removed, ADR-0036).
- Secrets only via connector env/file config (`GITHUB_CONNECTOR_` prefix),
  redacted `Debug`, never in agents, the database, JetStream or logs —
  proven by test.

No exactly-once claim: at-least-once with the journal's replay,
lease-reclaim + marker adoption, and the deterministic outcome id.

## Configuration

The app loads the connector's layered configuration (`[github]` in
`app.toml`, env `GITHUB_CONNECTOR_`, `--set`), validated at boot. Secrets
arrive only through it:

- `GITHUB_CONNECTOR_GITHUB__PRIVATE_KEY` — the App's RS256 private key (PEM).
- `GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET` — the webhook HMAC secret.
- `GITHUB_CONNECTOR_IAM__SERVICE_TOKEN` — the connector's iam credential.
- `GITHUB_CONNECTOR_EVENTS__NATS_USER` / `GITHUB_CONNECTOR_EVENTS__NATS_PASSWORD`
  — the connector's optional static bus identity (or
  `GITHUB_CONNECTOR_EVENTS__NATS_CREDENTIALS_FILE`, never both); validated at
  boot, never rendered.

Rotation: webhook-secret/private-key rotation = env update + rolling
restart (GitHub redelivers manually; the ledger fast path and deterministic
ids dedup); installation tokens self-rotate hourly.

### Snapshot retention (ADR-0027 §5)

Every stored snapshot is tracked in the connector's own `github_snapshots`
table (content address, key, size, `last_used_at`, expiry, tombstone). A
re-executed snapshot re-puts the object (idempotent) and upserts the row —
the re-adoption path refreshes `last_used_at`; the resurrection path
revives a tombstoned or hard-deleted row, so the next sweep never
re-deletes a fresh object.

The `[retention]` section (`GITHUB_CONNECTOR_RETENTION__…`) drives the
purge loop — **disabled by default: with the default config no row and no
object is ever deleted**, and the first pass runs only after one full
interval (never at boot):

| key | default | meaning |
|---|---|---|
| `enabled` | `false` | the master switch |
| `interval_secs` | `3600` | seconds between passes; `0` disables the loop entirely |
| `batch_size` | `500` | rows/objects per pass |
| `tombstone_grace_days` | `7` | the window before a tombstone row is hard-deleted |
| `orphan_grace_hours` | `24` | never touch objects younger than this (uploads in flight) |
| `snapshot_days` | `30` | the snapshot class duration; `0` keeps snapshots forever |

The duration must exceed the longest consumer workflow's deadline (the
committed `story-implementation` runs `deadline_secs = 5400`) — the
documented margin is what makes age-based expiry safe without a
cross-service `last_used` read. The sweep is tombstone-first (object
deletes re-verify the row is still tombstoned, so a resurrection is never
re-deleted), the orphan pass is confined to the connector's own
`connectors/github/snapshots/` prefix, and logs carry counts and keys —
never payload bytes, never credentials. The full transport/at-rest
posture lives in `docs/storage-security.md`.

## Acceptance and the live-GitHub limit

The acceptance suite (`tests/github_acceptance.rs`) proves the vendor
boundary and the generic `issue.comment` action against the REAL workflows
service, real IAM/NATS/Postgres, and a simulated GitHub — the only doubled
external service: the HMAC boundary and the gateway verify endpoint, the
engine retry and crash-adoption windows, the rate-limit/error mapping, the
guard denial, the secret hygiene, the installation-token re-mint and the
comment body bound — all driven through direct executions of inline
definitions (the removed triage trigger no longer starts workflows,
ADR-0036). The import suite (`tests/github_import.rs`) proves the ADR-0035
§6 family the same way — the opt-in, the exact upsert mapping, the
PublishAck-gated 202, the ledger honesty and the labeled-delivery negative
proof. The factory suite (`tests/factory_actions.rs`) proves the ADR-0026
round-4 actions (`github.repo.snapshot`, `github.pull_request.publish`)
the same way, including the crash/adoption windows and the secret hygiene
of the hand-off. **No live GitHub App is claimed** — the live validation
is the Story → PR runbook below.

## Live smoke runbook — the Software Factory loop (ADR-0026 §9)

**Status: NEVER EXECUTED.** This runbook is the mandatory human validation
of the Story → PR loop against a real GitHub App, to run after CI is green
and before any production claim. Every step is manual; the execution and
its evidence are recorded in the round's report. The automated acceptance
uses the simulator only — the first real run may surface behavioral deltas
(redirect handling, rate limits, permission scopes).

### 0. Prerequisites and safety

- A **dedicated private test repository** (e.g.
  `AIOverload-io/factory-smoke`), never a production repo: the loop pushes
  branches and opens PRs on it.
- A platform deployment with the object store configured (SeaweedFS
  default): the snapshot and change-set hand-off needs it.
- **Secrets stay out of Git**: the App private key (PEM), the webhook
  secret and the iam service tokens arrive only through the
  `GITHUB_CONNECTOR_` / service env or an untracked local config file.
  Never commit them, never paste them into an issue or a PR.

### 1. Register and install the GitHub App

1. GitHub → Settings → Developer settings → GitHub Apps → New App.
2. Permissions: **Contents: write** (snapshot read + ref/commit creation),
   **Pull requests: write** (PR creation), **Issues: write** (the existing
   comment action). No other permission.
3. Generate a private key (PEM download); note the App ID; set a webhook
   secret (the webhook ingress needs it; the factory actions do not use
   webhooks).
4. Install the App **on the test repository only**; note the installation
   id (the URL of the installation page ends with it).
5. If the App already exists, **widen its permissions** with Contents:
   write and Pull requests: write and accept the new permissions on the
   installation.

### 2. Configure the platform

1. Connector env: `GITHUB_CONNECTOR_GITHUB__APP_ID`,
   `GITHUB_CONNECTOR_GITHUB__PRIVATE_KEY` (the PEM, from the secret store),
   `GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET`,
   `GITHUB_CONNECTOR_GITHUB__INSTALLATIONS`,
   `GITHUB_CONNECTOR_OBJECTS__S3__*` (the platform bucket),
   `GITHUB_CONNECTOR_IAM__SERVICE_TOKEN`.
2. The repository catalog entry (data, never caller input):
   `GITHUB_CONNECTOR_GITHUB__REPOSITORIES__SMOKE__OWNER_REPO=AIOverload-io/factory-smoke`,
   `...__INSTALLATION=<id>`, `...__BASE_BRANCH=main`.
3. Publish the committed `story-implementation` definition
   (`crates/aioverload-workitems/contracts/workflows/story-implementation.json`)
   through the workflows guarded publish face.
4. Configure the workitems `[implementation_workflow]` binding if the name
   or version differs (boot warning otherwise), and the launcher's
   `story-implementer` profile with a real model.

### 3. Happy path — HTTP face

1. Create an epic and a story with `"target_repo": "smoke"` (HTTP
   `POST /v0/items`).
2. Assign the story to an agent with a valid delegation; wait for the
   proposal (`in_review`).
3. Approve (`POST /v0/items/{id}/decide {"approved": true}`); watch the
   story reach `implementing`.
4. **Observe on GitHub**: the snapshot download in the connector logs (no
   token anywhere but the GitHub leg), then the branch
   `aioverload/change-<step_execution_id>` and the PR appear — base `main`,
   the `<!-- aioverload:effect:<seid> -->` marker in the body, the diff
   equal to the agent's change-set.
5. The story reaches `pr_review` with the provider-neutral reference
   (`current_pr`); the attempt row carries the run id, base SHA and branch.
6. Merge the PR on GitHub; approve the story (`done`) — the attestation.

### 4. Happy path — NATS face

Repeat step 3 with the decide published on
`workitems.v0.item.<id>.cmd.decide` (a fresh proof from iam's
`POST /v0/command-proofs`, the reporter's credential): the identical
behavior — same status machine, same PR shape, same audit trail.

### 5. Review feedback — a second attempt

1. On a new story driven to `pr_review`, reject with a non-empty comment
   (`{"approved": false, "comment": "…"}`).
2. Observe a **new** branch and a **new** PR (the first untouched), and the
   comment quoted in the implementation run's prompt (the harness session
   log).
3. An empty or whitespace-only comment is a 422 and starts nothing.

### 6. Crash and adoption

1. Drive a story to `implementing`; when the branch exists on GitHub but
   the PR does not yet (watch the connector logs, or kill the connector
   process between the two — the journal lease is 45 s), kill
   `-9` the connector.
2. Restart it after the lease: the re-execution adopts the existing ref and
   opens exactly one PR (`"adopted": true` in the step output) — never a
   second PR, never a force-push over a human change.
3. Repeat, killing between the PR creation and the journal complete: the
   head search adopts the existing PR.

### 7. Cancellation

1. Drive a story to `implementing` with a long-running implementation;
   cancel it (`transition → cancelled`).
2. Verify: the execution ends `cancelled` (the authoritative
   `GET /v0/executions/{id}`), the run stops, the environment is destroyed
   (`docker ps` clean), **no PR appears on GitHub**, and the story is never
   resurrected by the reconciler.
3. The normal race: if a PR was already committed when the cancel lands,
   the story is cancelled and the PR is closed by hand — record it as the
   documented orphan, not a defect.

### 8. Empty change-set

1. Drive a story whose implementation changes nothing (the prompt contract
   still requires the manifest; the agent writes empty `changed`/`deleted`
   lists).
2. Observe: the run succeeds with an empty change-set artifact, and the
   publish opens a PR whose commit tree equals the base tree (zero file
   changes) — honest, visible on GitHub, never a silent no-op.

### 9. Verifications (every run)

- **PR**: exactly one per attempt; head `aioverload/change-<seid>`; base
  `main`; marker present; diff equal to the change-set; the commit parents
  the pinned base SHA.
- **Logs**: the connector logs carry no App private key, no JWT, no
  installation token, no S3 secret (redacted `Debug`); the workitems,
  workflows and launcher logs likewise.
- **Audit**: iam's trail (`GET /v0/audit`) shows the allows and any denial
  of the loop (decide, cancel, action invokes) with the right principals.
- **Secrets**: the App's settings page shows no unexpected permission; the
  installation token appears only on the connector→GitHub leg (never in a
  database row, a JetStream payload, an artifact or an agent environment —
  the in-env `env` of the implementation run shows no GitHub/S3/AWS
  material).
- **Cleanup**: `docker ps` shows no leftover run environment; the object
  store holds only the expected snapshots and change-sets; the test
  repository's branches/PRs are the ones the run created (delete the repo
  or the branches at the end).

### 10. PASS / FAIL criteria

- **PASS**: every numbered step behaves as written, the §9 verifications
  hold, and no secret appears anywhere it must not. Record the evidence
  (PR URLs, log excerpts, audit entries) in the round's report.
- **FAIL**: any deviation — a duplicate PR, a missing adoption, a leaked
  credential, a resurrected story, a leftover environment, a permission
  prompt beyond §1. Stop, record the evidence, file the defect; do not
  patch live and re-run without a reviewed fix.

## Development

```sh
cargo test --locked -- --test-threads=2   # SQLX_OFFLINE=true; real containers
cargo clippy --locked --all-targets -- -D warnings
cargo sqlx prepare --check                # against a migrated Postgres
```

The acceptance composes the workflows and github-connector modules in
process over their real bootstraps — the GitHub simulator is the only
doubled external service; the workitems suite's `tests/import_ingress.rs`
drives the TRUE delivery→item path against the real workitems and
github-connector modules.

## License

Apache-2.0.