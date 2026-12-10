# aioverload-shared

Shared base for AiOverload Rust apps: CLI flags, layered config, logging, and OTLP traces + metrics, errors as `Box<dyn Error + Send + Sync>` (no anyhow/thiserror). Two optional cargo features add the common axum HTTP bootstrap and the S3-compatible object storage client — both off by default.

## Optional features (off by default)

Every service builds on this crate, so its heavy dependencies stay behind cargo features a service opts into; dependents that do not enable a feature gain nothing from it.

### `http` — the common axum service bootstrap

[src/http.rs](src/http.rs): router setup, tracing and metrics middleware, request-id propagation, graceful shutdown, versioned route groups (`/v0` now; a surface graduating to `/v1` serves both until consumers migrate) and the mount for each service's OpenAPI document and IAM guard — one HTTP setup instead of five, so no service ever grows its own.

```rust
use aioverload_shared::http::{self, ApiVersion};
use axum::routing::get;
# fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
let service = axum::Router::new().route("/ping", get(|| async { "pong" }));
// fully assembled: state applied, IAM guard layered, contracts declared
let app = http::bootstrap(service)
    .versions([ApiVersion::V0]) // default; serve [V0, V1] while consumers migrate
    .openapi("{\"openapi\": \"3.1.0\"}".to_string()) // GET /openapi.json, the committed contract
    .build()?;
# Ok(())
# }
```

then, on a tokio runtime:

```rust
let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
http::serve(listener, app, http::shutdown_signal()).await?; // ctrl-c or SIGTERM, then drain
```

What the bootstrap adds to every request:

- **request ids**: the incoming `x-request-id` is honored when usable (non-empty, ≤128 chars) and propagated, otherwise a UUIDv7 is generated; the id is echoed on the response and extractable in handlers as `http::RequestId` from request extensions.
- **tracing**: a `http.request` span per request — method, path, request id, then status and duration — flowing to OTLP once `init` installed the subscriber.
- **metrics**: through the global OTel meter, `http.server.request.count` and `http.server.request.duration` (ms), labeled with method, route and status. The route label is the matched path template (e.g. `/v0/principals/{id}`) — the version prefix keeps the groups distinct during a migration; unmatched requests label `unmatched` so cardinality stays bounded.
- **graceful shutdown**: `serve` stops accepting once the shutdown future resolves, then drains every in-flight request before returning — the drain has no timeout. A second ctrl-c or SIGTERM during the drain force-stops immediately: `serve` returns and the listener closes, while in-flight connections are abandoned and close at process exit (exit the process, don't re-serve).

The router handed to `bootstrap` must already carry the service's IAM guard layer (aioverload-iam): routes declare their action/resource contract, the guard denies by default, and the OpenAPI document is the one public route. `serve` provides `ConnectInfo<SocketAddr>` to handlers (the guard's rate limiter uses it). The crate re-exports `axum` so services stay on the same version.

### `objects` — S3-compatible object storage (ADR-0008)

[src/objects.rs](src/objects.rs): the platform's object storage client via `object_store` — endpoint, bucket, region, credentials and `allow_http` from the layered config, so run artifacts and session exports land wherever the backend points (SeaweedFS by default; RustFS or any S3-compatible endpoint is a config change, never a code change).

```rust
use aioverload_shared::objects::ObjectStorageConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct AppConfig {
    #[serde(default)]
    s3: ObjectStorageConfig,
}

# fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
let config: AppConfig = aioverload_shared::config::load(aioverload_shared::config::ConfigRequest {
    file: None,
    env_prefix: "MYAPP_",
    overrides: &[],
})?;
let store = config.s3.client()?; // object_store::aws::AmazonS3
// store.put(&path, payload.into()).await?; — any ObjectStore operation
# Ok(())
# }
```

The `s3` config section (normal layering: `MYAPP_S3__…` env vars nest under `s3.…`):

| field | env | default | meaning |
|---|---|---|---|
| `endpoint` | `S3__ENDPOINT` | unset | S3 API endpoint override, e.g. `http://seaweedfs:8333`; unset = real AWS S3, addressed by region |
| `bucket` | `S3__BUCKET` | — | bucket name (enforced subset: 3–63 chars of lowercase letters, digits, dots, hyphens; AWS's stricter edges — leading/trailing dots or hyphens, adjacent dots — are the backend's to reject) |
| `region` | `S3__REGION` | unset (`us-east-1` in object_store) | signing region |
| `access_key_id` | `S3__ACCESS_KEY_ID` | — | static credentials, required as a pair |
| `secret_access_key` | `S3__SECRET_ACCESS_KEY` | — | static credentials, required as a pair |
| `allow_http` | `S3__ALLOW_HTTP` | `false` | permit plain `http://` endpoints (local SeaweedFS) |
| `sse_kms_key_id` | `S3__SSE_KMS_KEY_ID` | unset | KMS key id for server-side encryption (SSE-KMS), where the backend supports it |

`client()` fails fast at boot on incomplete or inconsistent config (empty bucket or credentials, endpoint without a scheme or host, `http://` without `allow_http`) — a typo dies at startup, not at the first request. The secret never renders in `Debug` (the KMS key id — an identifier, not a secret — is redacted there too). Building a client for an `http://` endpoint with `allow_http = true` emits one explicit boot warning: plaintext transport is a trusted-local-network posture, never a default. The client maps onto `AmazonS3Builder` per ADR-0008: the bucket rides on `with_url("s3://<bucket>")` (object_store 0.14 rejects plain `http://` URLs there), the endpoint override on `with_endpoint`, plus region, credentials, `with_allow_http` and `with_sse_kms_encryption` as configured — whether the backend actually encrypts is an infrastructure validation, never claimed by a local test (see `docs/storage-security.md`). The crate re-exports `object_store`.

## MSRV

Rust **1.97.1** — the platform MSRV (ADR-0010: cedar-policy 4.15 needs ≥1.89, rig-core 0.47.1 needs ≥1.97.1; revisit quarterly). Declared as `rust-version` in [Cargo.toml](Cargo.toml).

## Quickstart

```rust
use aioverload_shared::{cli::CommonArgs, config::{self, ConfigRequest}, init, opentelemetry, tracing};
use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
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

App config structs need `Deserialize` with serde defaults: a field that may be omitted carries
`#[serde(default)]` (or `#[serde(default = "...")]`), and a nested section's `Default` impl must
match its serde field defaults — an absent section deserializes through `Default`, a partial one
through the field attributes. The loader adds no defaults layer of its own.
Consumer apps need their own direct dependencies on clap (derive) and serde (derive): the derive macros
expand to `::clap`/`::serde` paths; this crate's re-exports share the API types only.

## Resolution orders

- Log directives: `--log-level` > `$RUST_LOG` > `"info"` (RUST_LOG syntax, e.g. `hyper=warn,info`).
- OTLP endpoint: `--otlp-endpoint` > `$OTEL_EXPORTER_OTLP_ENDPOINT` > telemetry disabled. Pass a base
  URL like `http://localhost:4318`; `/v1/traces` and `/v1/metrics` are appended.
- Config values: serde defaults < `--config` file (`.toml`/`.json` by extension) < `${PREFIX}__` env
  vars (`__` nests: `MYAPP_DB__URL` -> `db.url`) < `--set key=value` (dots nest: `--set db.url=...`).

`--log-format` picks the output shape: `pretty` (the default console view) and `json` (basic
`tracing-subscriber` JSON) stay for humans; `production-json` emits one flat JSON object per line
for a log pipeline. Every line carries `timestamp` (RFC 3339 UTC, milliseconds), `level`,
`service.name`, `target` and the event's own fields flattened alongside; `message` is there only
when the event has one, the `span` name only inside a span, the OpenTelemetry `trace_id`/`span_id`
only when an OpenTelemetry span is active (an OTLP endpoint configured; 32/16 lowercase hex), and a
`correlation_id` when the nearest enclosing span records `request_id` (the `http.request` span
does). An event field named like one of those reserved keys is emitted as `field.<name>`, so it
cannot shadow the value the pipeline reads.

## Releases

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io
publishing). Conventional `feat`/`fix` commits on `main` open a version-bump PR; merging it
produces the tag and the GitHub release. The pipeline runs with a dedicated release GitHub
App: until the `APP_ID` / `APP_PRIVATE_KEY` repo secrets are set, the release job only emits
a notice and waits.

## Notes

- This crate keeps a direct `tracing` dependency by design: it IS the org's tracing source, re-exporting `tracing` for every other crate. Services instrument through `aioverload_shared::tracing` (manual spans) instead of adding their own dependency; this crate's own modules use it directly.
- The OTLP/HTTP (http-proto) exporters use reqwest's blocking client on their own background threads; no ambient
  tokio runtime is needed. `shutdown()` is safe inside multi-thread tokio runtimes but blocks the calling thread
  up to ~5s per signal; never call it from a current-thread runtime's main thread (deadlock); `drop()` flushes best-effort.
- `init` installs the one global tracing subscriber; a second call returns an error and leaves the first setup fully working.
- `--set` keys are case-sensitive and must match serde field names; unknown keys are ignored (like unknown file keys).
- Env and `--set` values are magic-parsed like env vars: bools must be lowercase ("TRUE" does not parse).
- `service.name` is the name passed to `init`, unless `$OTEL_SERVICE_NAME` is set.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
