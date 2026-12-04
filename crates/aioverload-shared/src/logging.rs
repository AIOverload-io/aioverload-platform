//! Building blocks for the global subscriber; [`crate::init`] composes and installs them.

use crate::SharedResult;
use crate::cli::{CommonArgs, LogFormat};
use tracing_subscriber::EnvFilter;

/// EnvFilter from the effective directives (see `CommonArgs::effective_log_level`).
pub fn env_filter(args: &CommonArgs) -> SharedResult<EnvFilter> {
    let directives = args.effective_log_level();
    // restate the input because EnvFilter's own error does not mention it
    EnvFilter::try_new(&directives)
        .map_err(|e| format!("invalid log directives `{directives}`: {e}").into())
}

/// Fmt layer per `--log-format`; boxed because Pretty and Json are distinct types
/// (applied to a bare `Registry`, see `crate::init`).
pub fn fmt_layer(
    args: &CommonArgs,
) -> Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync> {
    match args.log_format {
        LogFormat::Pretty => Box::new(tracing_subscriber::fmt::layer().pretty()),
        LogFormat::Json => Box::new(tracing_subscriber::fmt::layer().json()),
    }
}
