# Storage security runbook — transport, at-rest, access control, retention

This runbook is the deployment half of ADR-0027 §8. The platform's rule is
the split itself: **everything testable in code is tested in code;
everything that requires real infrastructure is a runbook step with a named
validation.** No document or test claims a disk, bucket or backup was
encrypted because a config line exists — the checklist at the bottom is
where a deployment proves it, on real infrastructure, with a name and a
date.

What the code already guarantees (tested, not repeated here):

- `s3.allow_http = false` is the default and fails closed at boot on an
  `http://` endpoint; setting it to `true` with an `http://` endpoint
  builds the client but emits one explicit boot warning — *"plaintext S3
  transport is enabled; use only on a trusted local network"*.
- `s3.sse_kms_key_id` maps onto the S3 client's SSE-KMS option, so
  server-side encryption is a config line where the backend supports it.
- Every retention loop (launcher artifacts and run events, connector
  snapshots, IAM audit) is disabled by default, runs its first pass only
  after one full interval, and is bounded per pass.
- The IAM audit purge refuses `max_age_days` below 365 at boot, even when
  enabled.

Everything below is **not** provable from a developer machine. Treat each
section as a checklist item to validate in the target environment.

## 1. Object storage (S3-compatible)

- **Serve HTTPS and keep `allow_http = false`.** Plaintext is for a
  trusted local network only (the local SeaweedFS case); the boot warning
  is the tripwire, not a license. Example endpoint shape:
  `https://s3.internal.example:8333`.
- **Encrypt the bucket at rest.** Either backend-native volume/bucket
  encryption, or SSE-KMS via `s3.sse_kms_key_id = "<key id>"` where the
  backend supports it (SeaweedFS KMS, AWS KMS). The platform maps the
  option; **whether the backend actually encrypts is validated by the
  deployment, never by a local test** — write a canary object and verify
  the ciphertext/encryption headers on the backend side.
- **Per-service access keys, scoped by prefix policy.** No service holds
  another service's prefix credentials, and agents never hold any
  (ADR-0017):

  | Service | Prefix scope | Access |
  |---|---|---|
  | launcher | `<artifacts.prefix>/runs/*` | read/write |
  | connectors | `connectors/github/snapshots/*` | read/write |
  | connectors | the launcher's change-set prefix (`<artifacts.prefix>/runs/*`) | read only (the ADR-0026 hand-off) |
  | harness | `sessions/*` | read/write |

- **JetStream stream retention** for the run/audit event streams is
  broker configuration (stream limits), not platform code — set it
  deliberately and record the values in the checklist.

## 2. Postgres

- **TLS on the wire.** Use `sslmode=verify-full` with a pinned CA in
  every service's database URL, e.g.
  `postgres://svc_launcher:…@db.internal:5432/launcher?sslmode=verify-full&sslrootcert=/etc/aioverload/ca.crt`.
  `sslmode=require` is the floor; `verify-full` is the expectation (it
  pins the server certificate to the CA and the hostname). sqlx honors
  these parameters — no code change is involved, and none is claimed.
- **Least-privilege roles, one per service**, each owning exactly its own
  database/schema — never the dev superuser URLs the test stacks use:

  | Role | Owns |
  |---|---|
  | `svc_launcher` | the `launcher` database |
  | `svc_harness` | the `harness` database |
  | `svc_connectors` | the `connectors` database |
  | `svc_iam` | the `iam` database |
  | `svc_workflows` | the `workflows` database + the `dbos` schema |

- **Encrypt the volumes/disks** the clusters live on (and the WAL
  archive), with keys managed outside the host.
- **Backups: encrypted, and restore-tested.** `pg_dump` over TLS to
  encrypted storage is the baseline; a backup that was never restored is
  a hypothesis, not a backup. Record the last restore test in the
  checklist.

## 3. NATS

- **TLS listener** (`tls://` URLs for every service); plaintext 4222 is
  for the local dev stack only.
- **Per-service users with the exact subject ACLs** the platform already
  derives (ADR-0016/0021): command subjects per resource id, the audit
  stream, the deployment-credential accounts. No shared service account,
  no wildcard grants beyond the documented per-service set.

## 4. Retention operations

Every loop below is **off by default**; enabling one is a deliberate
operator act. All loops run their first pass after one full interval
(never at boot), in bounded batches, and log counts only — never payload
bytes, never credentials.

- **Launcher** (`[retention]`, `[events_retention]`): artifact classes
  (`run_output_days` 90, `run_events_days` 90, `change_set_days` 365 by
  default) and the run-event row purge (`terminal_after_days` 90). The
  tombstone grace (`tombstone_grace_days` 7) is the 410 window before a
  row hard-deletes; the orphan grace (`orphan_grace_hours` 24) protects
  uploads in flight.
- **Connectors** (`[retention]`): the snapshot class
  (`snapshot_days` 30 by default), same tombstone/orphan semantics.
- **IAM** (`[audit_retention]`): `max_age_days` 365 by default **and as a
  hard floor** — the boot validation refuses less, enabled or not.

**The deadline-margin invariant (load-bearing).** A retention duration
must exceed the longest consumer workflow's deadline by a wide margin:
the launcher's artifact classes are consumed by workflows whose longest
committed definition (`story-implementation`) has `deadline_secs = 5400`,
and the connector's snapshot is consumed by the launcher's seed within
one execution of its creation — the shipped durations (≥ 30 days) exceed
5400 s by two orders of magnitude. If you commit a longer workflow
definition, raise every class duration it can touch **before** enabling
retention, and re-check this invariant.

**Deferred surfaces (named, not forgotten).** `session_events` row
retention and the harness rollout objects (`sessions/<id>/rollout/`) are
deliberately **not** shipped in this round: no terminal session
transition exists to key a sweep on (`SessionStore::set_status` has no
caller), and a sweep keyed on anything else would purge live sessions'
history. They land with the future session-terminal round; the session
event **quota** already bounds per-session growth meanwhile.

**Honesty caveat (verbatim from the ADR).** The event-log artifact and
the rollout log are **best-effort** archives (the uploads warn and
continue on failure), so an operator enabling event-row purge accepts
that the rows may be the only complete copy of a run's history.

## 5. Validation checklist

Fill this in per deployment; an item without a name and a date is not
done. **Nothing on this list is claimed by the platform's tests or by
this document.**

| # | Item | Evidence | Validated by / date |
|---|---|---|---|
| 1 | S3 endpoint serves HTTPS; `allow_http = false` in every service config | boot logs (no plaintext warning), config dump | |
| 2 | Bucket encryption at rest active (backend-native or SSE-KMS) | canary object ciphertext/headers on the backend | |
| 3 | Per-service S3 keys scoped to the §1 prefixes; cross-prefix access denied | policy documents + a denied cross-prefix probe | |
| 4 | Postgres serves TLS; every service URL uses `sslmode=verify-full` with the CA | `pg_stat_ssl`, connection strings | |
| 5 | Per-service Postgres roles own exactly their §2 databases/schemas | `\du` / grants dump | |
| 6 | Volumes/disks and WAL archive encrypted | host/KMS attestation | |
| 7 | Backup pipeline encrypted and a restore was tested | restore log | |
| 8 | NATS TLS listener; per-service users carry the exact §3 ACLs | server config + a denied out-of-scope probe | |
| 9 | Retention durations re-checked against the longest consumer workflow deadline (§4 invariant) | config review | |
| 10 | JetStream stream retention set deliberately for the event streams | stream info dump | |

No real credential, key or connection string belongs in this document —
reference the secret store entry, never the value.
