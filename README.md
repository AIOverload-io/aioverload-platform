# aioverload-platform

The AiOverload monorepo (ADR-0024): one cargo workspace, one protected
`main`, affected-crates CI, independent per-crate releases. Process
boundaries are unchanged — every service keeps its own binary, state and
dual guarded faces; only the source layout and the CI/release mechanics
moved.

Status: **Round A** — the workspace root is bootstrapped and
`aioverload-shared` is imported with full history (14 commits) under
`crates/aioverload-shared`, tag `aioverload-shared-v0.1.0`. The remaining
crates (events, iam, sandbox, workflows, bridge, harness, launcher) and the
connectors tree follow in Rounds B–C; the uncommitted events/workflows/
connectors lanes are applied and reviewed separately inside the monorepo,
never interleaved with the merges.

## Layout

- `crates/aioverload-<name>/` — one crate per former repo, unchanged inside
  (src, tests, migrations, contracts, queries).
- `tools/xtask/` — std-only task binary; `cargo metadata` is the single
  authoritative dependency DAG (ADR-0024 §5).
- `tools/xtask/non-cargo-edges.txt` — committed edges cargo cannot see
  (`<dependent> -> <dependency>`: launcher→bridge image build,
  sandbox/workflows→iam contract fixtures).
- `tools/ci-extras.json` — per-crate CI extras (feature configurations,
  test args, doc pre-clean), carried verbatim per crate as it migrates.
- `docs/` — the platform runbooks (`storage-security.md`: transport,
  at-rest and access-control posture, retention operations — the
  deployment-validated half of ADR-0027 §8).
- Root `Cargo.toml` (`[workspace]` + `[workspace.dependencies]`),
  `Cargo.lock`, `rust-toolchain.toml` (MSRV 1.97.1), Apache-2.0 `LICENSE`.

## Develop

```sh
rustup toolchain install          # honors rust-toolchain.toml
cargo xtask affected --base origin/main   # affected-crate JSON (CI reads the same)
cargo fmt --all -- --check
cargo clippy -p aioverload-shared --locked --all-targets -- -D warnings
cargo test -p aioverload-shared --locked
cargo test -p aioverload-shared --locked --features http,objects
```

CI runs the affected set on PRs and the full workspace on `main`; the
stable required check is `ci-required`.

## License

Apache-2.0, same as every migrated crate.
