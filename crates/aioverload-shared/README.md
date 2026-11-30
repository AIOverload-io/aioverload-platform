# aioverload-shared

Shared base for AiOverload Rust apps: CLI flags, layered config, logging, and OTLP traces + metrics, errors as `Box<dyn Error + Send + Sync>` (no anyhow/thiserror).

## Quickstart

```rust
use aioverload_shared::{cli::CommonArgs, config::{self, ConfigRequest}, init, opentelemetry, tracing};
use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct AppConfig { db_url: String, port: u16 }

#[derive(Parser)]
struct Cli { #[command(flatten)] common: CommonArgs }

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    let config: AppConfig = config::load(ConfigRequest {
        file: cli.common.config.as_deref(),
        env_prefix: "MYAPP_",
        overrides: &cli.common.set,
    })?;

    let mut guard = init("my-app", &cli.common)?;

    let _span = tracing::info_span!("startup").entered(); // span -> OTLP
    tracing::info!(port = config.port, "starting");

    // metrics go through the global meter provider
    let counter = opentelemetry::global::meter("my-app").u64_counter("work.done").build();
    counter.add(1, &[]);

    guard.shutdown()?; // flush on exit; drop() also attempts shutdown, ignoring errors
    Ok(())
}
```

App config structs need `Serialize + Default + Deserialize`: the defaults layer serializes `T::default()`.
Consumer apps need their own direct dependencies on clap (derive) and serde (derive): the derive macros
expand to `::clap`/`::serde` paths; this crate's re-exports share the API types only.

## Resolution orders

- Log directives: `--log-level` > `$RUST_LOG` > `"info"` (RUST_LOG syntax, e.g. `hyper=warn,info`).
- OTLP endpoint: `--otlp-endpoint` > `$OTEL_EXPORTER_OTLP_ENDPOINT` > telemetry disabled. Pass a base
  URL like `http://localhost:4318`; `/v1/traces` and `/v1/metrics` are appended.
- Config values: struct defaults < `--config` file (`.toml`/`.json` by extension) < `${PREFIX}__` env
  vars (`__` nests: `MYAPP_DB__URL` -> `db.url`) < `--set key=value` (dots nest: `--set db.url=...`).

## Releases

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io
publishing). Conventional `feat`/`fix` commits on `main` open a version-bump PR; merging it
produces the tag and the GitHub release. The pipeline runs with a dedicated release GitHub
App: until the `APP_ID` / `APP_PRIVATE_KEY` repo secrets are set, the release job only emits
a notice and waits.

## Notes

- The OTLP/HTTP (http-proto) exporters use reqwest's blocking client on their own background threads; no ambient
  tokio runtime is needed. `shutdown()` is safe inside multi-thread tokio runtimes but blocks the calling thread
  up to ~5s per signal; never call it from a current-thread runtime's main thread (deadlock); `drop()` flushes best-effort.
- `init` installs the one global tracing subscriber; a second call returns an error and leaves the first setup fully working.
- `--set` keys are case-sensitive and must match serde field names; unknown keys are ignored (like unknown file keys).
- Env and `--set` values are magic-parsed like env vars: bools must be lowercase ("TRUE" does not parse).
- `service.name` is the name passed to `init`, unless `$OTEL_SERVICE_NAME` is set.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
