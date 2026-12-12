//! Shared base for AiOverload Rust apps: common CLI flags, layered configuration,
//! logging, and optional OTLP traces + metrics, all wired up by [`init`].
//! Optional capabilities sit behind cargo features, off by default so
//! dependents gain nothing unless they opt in — the common axum service
//! bootstrap (module `http`, feature `http`) and the S3-compatible object
//! storage client (module `objects`, feature `objects`).

#![deny(missing_docs)]

pub mod cli;
pub mod config;
pub mod logging;
pub mod observability;
pub mod replica;

#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "objects")]
pub mod objects;

// re-exported so consuming apps share the same version-sensitive crates
pub use clap;
pub use opentelemetry;
pub use tracing;

#[cfg(feature = "http")]
pub use axum;
#[cfg(feature = "objects")]
pub use object_store;

pub use observability::ObservabilityGuard;

/// Plain boxed errors, no anyhow/thiserror.
pub type SharedResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Install the one global tracing subscriber (env filter + fmt layer, plus the OTLP
/// layer when the effective endpoint resolves) and return the observability guard.
/// Fails if a global subscriber is already installed.
pub fn init(service_name: &str, args: &cli::CommonArgs) -> SharedResult<ObservabilityGuard> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let fmt = logging::fmt_layer(args, service_name);
    let filter = logging::env_filter(args)?;

    // telemetry is only built when the effective OTLP endpoint resolves
    let (otel_layer, guard) = match args.effective_otlp_endpoint() {
        Some(endpoint) => {
            let (tracer, guard) = observability::setup(service_name, &endpoint)?;
            (
                Some(tracing_opentelemetry::layer().with_tracer(tracer)),
                guard,
            )
        }
        None => (None, ObservabilityGuard::disabled()),
    };

    tracing_subscriber::registry()
        .with(fmt)
        // correlation ids ride on span extensions for every format, unused by pretty/json;
        // it sits above the boxed fmt layer, which only implements Layer<Registry>
        .with(logging::CorrelationLayer::default())
        .with(filter)
        .with(otel_layer)
        .try_init()
        .map_err(|e| format!("failed to install global subscriber: {e}"))?;
    // globals only after a successful install, so a failed init cannot poison them (B1)
    guard.register_globals();
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use crate::cli::CommonArgs;
    use clap::Parser;

    /// The only test that installs the global subscriber; all others must not.
    #[test]
    fn init_without_endpoint_is_ok() {
        let _env = crate::cli::ENV_LOCK.lock().unwrap();
        unsafe { std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT") }

        let args = CommonArgs::try_parse_from(["test-service"]).unwrap();
        let guard = crate::init("test-service", &args).unwrap();
        drop(guard);
    }
}
