//! Common CLI flags, meant to be `#[command(flatten)]`ed into each app's parser.

use clap::{Parser, ValueEnum};
use std::path::PathBuf;

/// Output format for logs, selected via `--log-format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable console output.
    Pretty,
    /// One basic `tracing-subscriber` JSON object per line.
    Json,
    /// One flat JSON object per line for log pipelines: service name, trace and
    /// span ids, correlation id, plus the event's fields.
    #[value(name = "production-json")]
    ProductionJson,
}

/// Options shared by all AiOverload apps; flatten into each app's own `Parser`.
#[derive(Debug, Clone, Parser)]
pub struct CommonArgs {
    /// Path to the app config file (.toml or .json, picked by extension).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Log directives in RUST_LOG syntax (e.g. "debug" or "hyper=warn,info").
    #[arg(long, value_name = "LEVEL")]
    pub log_level: Option<String>,

    /// Output format for logs.
    #[arg(long, value_enum, default_value_t = LogFormat::Pretty)]
    pub log_format: LogFormat,

    /// OTLP base endpoint (e.g. http://localhost:4318); telemetry is off when unset.
    #[arg(long, value_name = "URL")]
    pub otlp_endpoint: Option<String>,

    /// Override a config value; KEY may use dots to reach nested fields. Repeatable.
    #[arg(long, value_name = "KEY=VALUE", value_parser = parse_set)]
    pub set: Vec<(String, String)>,
}

fn parse_set(raw: &str) -> Result<(String, String), String> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("--set expects KEY=VALUE, missing '=' in \"{raw}\""))?;
    Ok((key.to_string(), value.to_string()))
}

impl CommonArgs {
    /// Effective log directives: `--log-level` > `$RUST_LOG` > `"info"`.
    /// An empty flag value counts as absent, same as an empty env var.
    pub fn effective_log_level(&self) -> String {
        self.log_level
            .clone()
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var("RUST_LOG").ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| "info".to_string())
    }

    /// Effective OTLP base endpoint: `--otlp-endpoint` > `$OTEL_EXPORTER_OTLP_ENDPOINT` > telemetry disabled.
    /// An empty flag value counts as absent, same as an empty env var.
    pub fn effective_otlp_endpoint(&self) -> Option<String> {
        self.otlp_endpoint
            .clone()
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .filter(|v| !v.is_empty())
            })
    }
}

/// Serializes tests that read or write `RUST_LOG` / `OTEL_EXPORTER_OTLP_ENDPOINT`.
#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn defaults_when_no_flags() {
        let args = CommonArgs::try_parse_from(["app"]).unwrap();
        assert_eq!(args.config, None);
        assert_eq!(args.log_level, None);
        assert_eq!(args.log_format, LogFormat::Pretty);
        assert_eq!(args.otlp_endpoint, None);
        assert!(args.set.is_empty());
    }

    #[test]
    fn set_parses_key_value_pairs() {
        let args =
            CommonArgs::try_parse_from(["app", "--set", "db.pool_size=10", "--set", "token=a=b"])
                .unwrap();
        assert_eq!(
            args.set,
            vec![
                ("db.pool_size".to_string(), "10".to_string()),
                ("token".to_string(), "a=b".to_string()),
            ]
        );
    }

    #[test]
    fn set_without_equals_is_rejected() {
        let err = CommonArgs::try_parse_from(["app", "--set", "db.pool_size"]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("KEY=VALUE"),
            "error should explain the format: {msg}"
        );
    }

    #[test]
    fn log_level_resolution_order() {
        let _env = ENV_LOCK.lock().unwrap();

        let flag = CommonArgs::try_parse_from(["app", "--log-level", "warn"]).unwrap();
        unsafe { std::env::set_var("RUST_LOG", "debug") }
        assert_eq!(flag.effective_log_level(), "warn", "flag beats env");

        let no_flag = CommonArgs::try_parse_from(["app"]).unwrap();
        assert_eq!(
            no_flag.effective_log_level(),
            "debug",
            "env used when flag missing"
        );

        unsafe { std::env::remove_var("RUST_LOG") }
        let neither = CommonArgs::try_parse_from(["app"]).unwrap();
        assert_eq!(neither.effective_log_level(), "info", "fallback is info");
    }

    #[test]
    fn otlp_endpoint_resolution_order() {
        let _env = ENV_LOCK.lock().unwrap();

        let flag =
            CommonArgs::try_parse_from(["app", "--otlp-endpoint", "http://flag:4318"]).unwrap();
        unsafe { std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", "http://env:4318") }
        assert_eq!(
            flag.effective_otlp_endpoint().as_deref(),
            Some("http://flag:4318"),
            "flag beats env"
        );

        let no_flag = CommonArgs::try_parse_from(["app"]).unwrap();
        assert_eq!(
            no_flag.effective_otlp_endpoint().as_deref(),
            Some("http://env:4318"),
            "env used when flag missing"
        );

        unsafe { std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT") }
        let neither = CommonArgs::try_parse_from(["app"]).unwrap();
        assert_eq!(
            neither.effective_otlp_endpoint(),
            None,
            "unset means disabled"
        );
    }

    #[test]
    fn empty_log_level_flag_falls_back() {
        let _env = ENV_LOCK.lock().unwrap();

        let args = CommonArgs::try_parse_from(["app", "--log-level", ""]).unwrap();
        assert_eq!(
            args.effective_log_level(),
            "info",
            "empty flag behaves as absent"
        );

        unsafe { std::env::set_var("RUST_LOG", "debug") }
        assert_eq!(
            args.effective_log_level(),
            "debug",
            "empty flag falls back to $RUST_LOG"
        );
        unsafe { std::env::remove_var("RUST_LOG") }
    }

    #[test]
    fn empty_otlp_endpoint_flag_falls_back() {
        let _env = ENV_LOCK.lock().unwrap();

        let args = CommonArgs::try_parse_from(["app", "--otlp-endpoint", ""]).unwrap();
        assert_eq!(
            args.effective_otlp_endpoint(),
            None,
            "empty flag behaves as absent"
        );

        unsafe { std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", "http://env:4318") }
        assert_eq!(
            args.effective_otlp_endpoint().as_deref(),
            Some("http://env:4318"),
            "empty flag falls back to env"
        );
        unsafe { std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT") }
    }
}
