# aioverload-connectors

Vendor-boundary connectors for the AiOverload platform (ADR-0023): a
vendor-neutral library plus vendor modules and independently deployable
binaries. Connectors are vendor adapters, not orchestration — they run
**out of process** from aioverload-workflows and speak only the guarded,
journaled NATS action wire of aioverload-events. A connector never imports
the orchestrator or its engine, and no agent ever sees a connector
credential.

The first vendor is **GitHub**: an issue labeled with the configured triage
label starts a durable workflow; a bounded agent step runs through the real
launcher; a comment is published back by the GitHub App bot.

## Layout

One crate, no workspace, no plugin machinery:

- `src/ingress.rs` — the public webhook boundary's neutral half: raw-body
  HMAC-SHA256, constant-time, 1 MiB, and the response vocabulary.
- `src/store.rs` — the delivery ledger (audit and fast path, **never a
  gate**) and the connector command journal (its own idempotence
  authority), exactly two tables (`migrations/0001`).
- `src/start.rs` — the idempotent start client: deterministic
  WorkItem/Job/execution/envelope ids, the guarded journaled start command.
- `src/consumer.rs` — the guarded action consumer: the hold/lease/ack_wait
  budget, the outcome publish and replay.
- `src/guard.rs` — the iam/events guard adapters (proof, delegation, Cedar,
  audit, minting).
- `src/ids.rs` — the deterministic UUIDv5 derivations.
- `src/config.rs` — the redacted-secret configuration helper.
- `src/github/` — the GitHub vendor module: the committed ConnectorManifest
  (`contracts/github/manifest.json`), the `GITHUB_CONNECTOR_` configuration,
  the App API client (RS256 App JWT, installation tokens, marker search,
  comment create), the `issues.labeled[triage_label]` trigger, and the
  `issue.comment` action.
- `src/bin/github-connector.rs` — the independently deployable binary.

Adding a vendor = one module + one binary + one manifest, with zero
neutral-library change.

## Safety rules (ADR-0022 C1–C8, unchanged)

- GitHub App installation tokens, never a PAT; permissions **Issues: write**
  only; in-memory cache with a re-mint margin.
- HMAC-SHA256 over the raw body, constant-time, 1 MiB cap, GitHub's official
  test vector committed. GitHub does **not** automatically redeliver after a
  502/timeout — re-delivery is manual (UI/API) or a new label = a new Job.
- Exactly one configurable trigger: `issues.labeled` with `triage_label`.
- The delivery ledger is audit and fast path, never a gate; every incomplete
  redelivery re-drives the idempotent start.
- Bounded hold ≤ 30 s, journal lease 45 s, `ack_wait` 60 s; long retry
  belongs to step attempts, never the handler.
- Invisible-marker comment dedup (`<!-- aioverload:effect:<seid> -->`), the
  300-newest-comments shortcut honestly recorded; body ≤ 65,536.
- The `ConnectorAction` contract (any verified publisher, deliberate) with
  confinement by exact per-service NATS ACLs and the connector subject
  segment.
- Secrets only via connector env/file config (`GITHUB_CONNECTOR_` prefix),
  redacted `Debug`, never in agents, the database, JetStream or logs —
  proven by test.

No exactly-once claim: at-least-once with the journal's replay,
lease-reclaim + marker adoption, and the deterministic outcome id.

## Configuration

The binary loads layered configuration (defaults <- file <- env
`GITHUB_CONNECTOR_` <- `--set`), validated at boot. Secrets arrive only
through it:

- `GITHUB_CONNECTOR_GITHUB__PRIVATE_KEY` — the App's RS256 private key (PEM).
- `GITHUB_CONNECTOR_GITHUB__WEBHOOK_SECRET` — the webhook HMAC secret.
- `GITHUB_CONNECTOR_IAM__SERVICE_TOKEN` — the connector's iam credential.

Rotation: webhook-secret/private-key rotation = env update + rolling
restart (GitHub redelivers manually; the ledger fast path and deterministic
ids dedup); installation tokens self-rotate hourly.

## Acceptance and the live-GitHub limit

The acceptance suite (`tests/github_acceptance.rs`) proves A1–A14 of the
design against the REAL workflows service, real IAM/NATS/Postgres, and a
simulated GitHub — the only doubled external service. **No live GitHub App
is claimed.** The later human smoke checklist:

1. Register a real GitHub App (Issues: write, a webhook secret, a private
   key), install it on a test repository.
2. Configure the connector with the real App credentials and a public
   webhook URL.
3. Apply the triage label to a real issue; observe one delivery, one
   workflow run, one bot-authored comment (the marker invisible).
4. Redeliver the delivery from the GitHub UI; observe the fast-path ack and
   no duplicate.
5. Observe the real rate-limit headers and the 10-second ack under real
   latency.

## Development

```sh
cargo test --locked -- --test-threads=2   # SQLX_OFFLINE=true; real containers
cargo clippy --locked --all-targets -- -D warnings
cargo sqlx prepare --check                # against a migrated Postgres
```

The acceptance composes the workflows service in process from its published
library; the A12 real-launcher acceptance is blocked on the launcher,
sandbox and harness adapting to the events lane's `CommandContract.connector`
field (a cross-repo publication dependency, documented in the test file).

## License

Apache-2.0.