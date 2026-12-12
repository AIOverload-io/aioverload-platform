# aioverload-platform

The AiOverload platform monorepo (ADR-0024): one cargo workspace, one
concern per crate, every crate building on `aioverload-shared`. All fourteen
crates are here — this repository is the canonical, public source for the
platform; the eight legacy per-crate repositories are archived read-only
history (see [Legacy](#legacy)).

Deployment boundaries (ADR-0038 as revised by ADR-0039, M2 cutover):
[`aioverload-app`](crates/aioverload-app) is the single control-plane binary,
hosting IAM, launcher, Flow workflows, Factory workitems, official connectors,
sandbox and the presentation-only Portal as libraries over their per-domain
stores. [`aioverload-harness`](crates/aioverload-harness) deploys separately,
[`aioverload-bridge`](crates/aioverload-bridge) is the per-run sidecar, and
[`aioverload-iam-cli`](crates/aioverload-iam-cli) is the admin/bootstrap CLI.

## Crates

| Crate | What it is |
|---|---|
| [`aioverload-shared`](crates/aioverload-shared) | The base every crate builds on: CLI flags, layered config, logging, OTLP traces + metrics, plus optional `http` (the common axum service bootstrap) and `objects` (S3-compatible object storage) features |
| [`aioverload-events`](crates/aioverload-events) | Event-driven library, NATS first: typed versioned subjects, the common event envelope, request-reply, JetStream, the canonical lifecycle events, the guarded command/action wire, JSON Schema contracts |
| [`aioverload-iam`](crates/aioverload-iam) | The IAM core library every module embeds: principals and delegation, PASETO v4 tokens, argon2id API keys, the Cedar policy store and generator, the authorizer and HTTP guard, scoped NATS credentials, audit events |
| [`aioverload-iam-server`](crates/aioverload-iam-server) | The IAM domain library hosted by `aioverload-app`: token exchange, delegations, NATS and deployment credentials, command proofs, principal/role/API-key administration, the audit query |
| [`aioverload-iam-cli`](crates/aioverload-iam-cli) | The IAM admin CLI: sign in, manage principals, roles and API keys, mint delegations and NATS credentials, query the audit trail and running environments |
| [`aioverload-sandbox`](crates/aioverload-sandbox) | The agent sandbox library hosted by `aioverload-app`: container environments over Docker or Podman (bollard) — declarative manifests, toolset and service catalogs as data, isolation by default, lifecycle events, the guarded environment API |
| [`aioverload-workflows`](crates/aioverload-workflows) | Durable workflow orchestration hosted by `aioverload-app`: versioned `WorkflowDefinition`s as data, one generic DBOS-backed interpreter, a guarded dual-face HTTP + NATS API, effects via guarded journaled NATS commands |
| [`aioverload-connectors`](crates/aioverload-connectors) | Vendor-boundary connectors: a vendor-neutral library plus official vendor modules hosted in process by `aioverload-app` (GitHub first), speaking only the guarded NATS action wire |
| [`aioverload-workitems`](crates/aioverload-workitems) | The agent-native work-item library hosted by `aioverload-app`: the provider-neutral WorkItem domain, Projects with membership and repository references, the Epic→Story hierarchy, the status machines, the Story-to-PR loop, dual guarded faces |
| [`aioverload-bridge`](crates/aioverload-bridge) | The deployment bridge sidecar: the only credentialed path between an agent and the platform — one versioned JSON-lines agent protocol, a guarded NATS command face |
| [`aioverload-harness`](crates/aioverload-harness) | The separately deployed agent runtime: sessions with the codex event taxonomy, the agent loop over rig providers, MCP tools through rmcp, every tool call Cedar-gated, rollout logs on object storage |
| [`aioverload-launcher`](crates/aioverload-launcher) | Agent launches hosted by `aioverload-app`: one guarded API turning a prompt into a running harness — catalog-driven dispatch, a delegated agent in a sandboxed environment, streamed and recorded output, artifacts, lifecycle on the bus |
| [`aioverload-portal`](crates/aioverload-portal) | The presentation-only Portal library hosted by `aioverload-app` (ADR-0032, M2): its own static assets (vanilla HTML/CSS/JS, no framework, no build step) served on the app's HTTP face — no store, no token, no authorization logic; the browser calls the guarded routes with the caller's bearer |
| [`aioverload-app`](crates/aioverload-app) | The control plane (ADR-0038/0039): composes IAM, launcher, workflows, workitems, official connectors, Portal and sandbox as libraries, with `api`/`worker` roles, JetStream handoff when split, passive store protection, the Docker `RuntimeBackend` and the DBOS `LaunchDefinedAgent` use case |
| [`tools/xtask`](tools/xtask) | The std-only task runner (`cargo xtask ...`): affected-crates computation from the cargo-metadata DAG plus the committed non-Cargo edges; repo automation, excluded from releases |

## Platform principles

- **Guard-first.** A Cedar decision precedes every HTTP route, every tool
  call and every NATS command subject, deny by default, every decision
  audited. Policies are generated from the committed route contracts, not
  hand-written.
- **Dual-face, async-first.** A service's operations are exposed twice:
  as a guarded HTTP API and as guarded, journaled NATS commands — the bus
  is the default path between services.
- **Versioned, committed contracts.** OpenAPI documents (utoipa), JSON
  Schemas (schemars) and Cedar baselines are generated from the code,
  committed in each crate's `contracts/`, and drift-gated by CI.
- **SQL-first Postgres.** Queries live in `queries/*.sql`, compile-time
  checked by sqlx, with per-crate offline caches committed under `.sqlx/`.
- **S3-compatible object storage** through `object_store` — artifacts,
  session logs and change-sets land wherever the configured backend points
  (see `docs/storage-security.md`).
- **Dynamic by default.** Harnesses, toolsets, services, providers, tools
  and repositories are catalog/registry entries — data, never code
  branches.

## Layout

- `crates/aioverload-<name>/` — one crate per former repo, unchanged
  inside (src, tests, migrations, contracts, queries, catalogs).
- `tools/xtask/` — the std-only task binary; `cargo metadata` is the single
  authoritative dependency DAG (ADR-0024 §5).
- `tools/xtask/non-cargo-edges.txt` — committed edges cargo cannot see
  (`<dependent> -> <dependency>`: launcher→bridge image build,
  sandbox/workflows→iam contract fixtures).
- `tools/ci-extras.json` — per-crate CI extras (feature configurations,
  test args, doc pre-clean, sqlx flags, the launcher bridge-image build),
  carried verbatim per crate.
- `docs/` — the platform runbooks (`storage-security.md`: transport,
  at-rest and access-control posture, retention operations).
- Root `Cargo.toml` (`[workspace]` + the authoritative
  `[workspace.dependencies]` table), `Cargo.lock`,
  `rust-toolchain.toml` (MSRV 1.97.1, deliberate pin), Apache-2.0
  `LICENSE`.

## Develop

The pinned toolchain comes from `rust-toolchain.toml` (1.97.1, with
rustfmt and clippy); `rustup toolchain install` honors it.

```sh
rustup toolchain install                     # the pinned 1.97.1 toolchain
cargo xtask affected --base origin/main      # affected-crate JSON (CI reads the same)
cargo fmt --all -- --check
cargo clippy -p aioverload-shared --locked --all-targets -- -D warnings
cargo test -p aioverload-shared --locked
cargo test -p aioverload-shared --locked --features http,objects
```

- The integration suites boot real Postgres and NATS containers
  (testcontainers / bollard): **Docker must be running**. The workflows,
  connectors, workitems, bridge and launcher suites run with
  `--test-threads=2` (the committed `test_args` in
  `tools/ci-extras.json`).
- The sqlx-owning crates carry committed offline caches under `.sqlx/`;
  regenerate from a migrated Postgres with `cargo sqlx prepare` run from
  the crate directory. The launcher and the harness compile their own and
  the sandbox crate's query macros, so their caches need a database
  holding both schemas (see the `sqlx` job in
  `.github/workflows/ci.yml`).
- Committed contracts regenerate through their drift tests after an
  intentional change, e.g. `UPDATE_CONTRACTS=1 cargo test` (OpenAPI and
  Cedar) or `UPDATE_SCHEMAS=1 cargo test --test schemas` (events' JSON
  Schemas) — a plain run fails on drift.

## CI

One workflow, `.github/workflows/ci.yml`:

- **PRs run the affected set**: `cargo xtask affected --base <ref>` maps
  the diff through the cargo-metadata DAG plus the committed non-Cargo
  edges; root/unknown changes and any mapping failure fail toward running
  everything.
- **Pushes to `main` run the full workspace** — `main` stays the truth.
- Every run also gates `cargo fmt`, `cargo audit` (the org ignore list in
  `.cargo/audit.toml`) and the xtask tool itself.
- The online sqlx gate boots each affected crate's own schema on a fresh
  Postgres — for the launcher and harness BOTH the sandbox and own
  schemas — and runs `cargo sqlx prepare --check` against the crate's
  committed `.sqlx` cache.
- `ci-required` is the stable aggregate required check.

## Releases

Independent per-crate releases via release-plz (one root
`release-plz.toml`, workspace mode), **git-only**: version-bump and
changelog PRs, git tags `aioverload-<crate>-v<version>`, crate-local
`CHANGELOG.md`, GitHub Releases. `publish = false` — nothing is ever
published to crates.io. Conventional `feat`/`fix` commits on `main` drive
the versions; `tools/xtask` is excluded.

**Release automation is currently paused.** The workflow
(`.github/workflows/release-plz.yml`) runs releases exclusively with a
dedicated release GitHub App's installation token (the org policy forbids
the built-in `GITHUB_TOKEN` from opening PRs), and until the repo secrets
`APP_ID` and `APP_PRIVATE_KEY` (the release App's id and private key) are
configured it only emits a notice and waits.

To enable it: create the release GitHub App, install it on this
repository, and set the `APP_ID` and `APP_PRIVATE_KEY` repository secrets.
Every push to `main` then runs release-plz as configured.

One manual step is still future work: the one-time first release of
`aioverload-shared` (the annotated tag `aioverload-shared-v0.1.0` already
exists — everything after it can be automated).

## Legacy

The eight legacy per-crate repositories — `aioverload-shared`,
`aioverload-events`, `aioverload-iam` (the former iam workspace,
iam-server and iam-cli included), `aioverload-sandbox`,
`aioverload-workflows`, `aioverload-bridge`, `aioverload-harness` and
`aioverload-launcher` — are **archived on GitHub**: read-only history
(tags, releases, PRs), never deleted, never rewritten, nothing new
committed there. Each carries a README pointer to this monorepo.

## License

Apache-2.0, same as every migrated crate — see [LICENSE](LICENSE).
