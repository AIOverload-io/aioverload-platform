//! Layered configuration: struct defaults <- config file <- env vars <- `--set` overrides.

use figment::Figment;
use figment::providers::{Format, Json, Serialized, Toml};
use figment::util::nest;
use figment::value::Value;
use serde::de::DeserializeOwned;
use std::path::Path;

use crate::SharedResult;

/// What to load: config file, env var prefix, and `--set` overrides.
pub struct ConfigRequest<'a> {
    /// Config file path, parsed as `.toml` or `.json` by extension; must exist when given.
    pub file: Option<&'a Path>,
    /// Env var prefix; `MYAPP_DB__URL=x` nests as `db.url`.
    pub env_prefix: &'a str,
    /// Dotted-key overrides, highest precedence (typically `CommonArgs::set`).
    pub overrides: &'a [(String, String)],
}

/// Load with the env layer taken from the process environment.
pub fn load<T>(req: ConfigRequest<'_>) -> SharedResult<T>
where
    T: serde::Serialize + DeserializeOwned + Default,
{
    // std::env::vars() panics on non-UTF-8 vars, so read vars_os + lossy like figment's Env does
    load_with_env(
        req,
        std::env::vars_os().map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        }),
    )
}

/// Like [`load`], but the env layer comes from `env` pairs instead of the process
/// environment, so tests need not mutate process env.
pub fn load_with_env<T, I, K, V>(req: ConfigRequest<'_>, env: I) -> SharedResult<T>
where
    T: serde::Serialize + DeserializeOwned + Default,
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    // every layer targets the default profile, so merge order alone decides precedence
    let mut figment = Figment::from(Serialized::defaults(T::default()));

    if let Some(file) = req.file {
        match file.extension().and_then(|e| e.to_str()) {
            Some("toml") => figment = figment.merge(Toml::file_exact(file)),
            Some("json") => figment = figment.merge(Json::file_exact(file)),
            _ => {
                return Err(format!(
                    "unsupported config file `{}`: expected .toml or .json",
                    file.display()
                )
                .into());
            }
        }
    }

    // applied sources are kept so extract errors can say where a bad value came from
    let mut applied: Vec<String> = Vec::new();

    // env keys not matching the prefix or degenerate keys are silently skipped, like figment's Env
    for (raw_key, value) in env {
        if let Some(key) = env_key(req.env_prefix, raw_key.as_ref().trim()) {
            applied.push(format!("env {}", raw_key.as_ref()));
            figment = figment.merge(Serialized::defaults(nest(
                &key,
                parse_value(value.as_ref()),
            )));
        }
    }
    for (key, value) in req.overrides {
        let Some(nested_key) = override_key(key.trim()) else {
            return Err(format!("invalid --set key `{key}`: empty segment in dotted key").into());
        };
        applied.push(format!("--set {key}={value}"));
        figment = figment.merge(Serialized::defaults(nest(&nested_key, parse_value(value))));
    }

    match figment.extract::<T>() {
        Ok(config) => Ok(config),
        Err(e) if applied.is_empty() => Err(e.into()),
        Err(e) => Err(format!("{e} (applied from: {})", applied.join(", ")).into()),
    }
}

/// Env key transform mirroring figment's `Env::prefixed` + `split("__")` semantics:
/// case-insensitive prefix strip, `__` becomes nesting, lowercase, degenerate keys skipped.
fn env_key(prefix: &str, key: &str) -> Option<String> {
    if !key
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    {
        return None;
    }
    let key = key[prefix.len()..].replace("__", ".");
    if key.split('.').any(str::is_empty) {
        return None;
    }
    Some(key.to_ascii_lowercase())
}

/// Override keys address serde field names as written; dots nest.
fn override_key(key: &str) -> Option<String> {
    if key.split('.').any(str::is_empty) {
        None
    } else {
        Some(key.to_string())
    }
}

/// Figment's magic parse, same as its Env provider: "1" -> 1, "true" -> true, else string.
fn parse_value(raw: &str) -> Value {
    raw.parse().expect("figment value parsing is infallible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Db {
        url: String,
        pool_size: u32,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Config {
        host: String,
        port: u16,
        db: Db,
    }

    fn fixture(name: &str, contents: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("aioverload-shared-tests-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn load(
        file: Option<&Path>,
        env: &[(&str, &str)],
        overrides: &[(String, String)],
    ) -> SharedResult<Config> {
        load_with_env(
            ConfigRequest {
                file,
                env_prefix: "TESTAPP_",
                overrides,
            },
            env.iter().copied(),
        )
    }

    fn set(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn struct_defaults_when_no_layers() {
        assert_eq!(load(None, &[], &[]).unwrap(), Config::default());
    }

    #[test]
    fn file_beats_defaults() {
        let file = fixture(
            "file_beats_defaults.toml",
            "host = \"file\"\nport = 8000\n[db]\nurl = \"file-db\"\n",
        );
        assert_eq!(
            load(Some(&file), &[], &[]).unwrap(),
            Config {
                host: "file".into(),
                port: 8000,
                db: Db {
                    url: "file-db".into(),
                    pool_size: 0
                }
            }
        );
    }

    #[test]
    fn env_beats_file_and_nests_dunder() {
        let file = fixture("env_beats_file.toml", "host = \"file\"\nport = 8000\n");
        assert_eq!(
            load(
                Some(&file),
                &[("TESTAPP_PORT", "9000"), ("TESTAPP_DB__URL", "env-db")],
                &[]
            )
            .unwrap(),
            Config {
                host: "file".into(),
                port: 9000,
                db: Db {
                    url: "env-db".into(),
                    pool_size: 0
                }
            }
        );
    }

    #[test]
    fn set_beats_env() {
        let cfg = load(None, &[("TESTAPP_PORT", "9000")], &set(&[("port", "1000")])).unwrap();
        assert_eq!(cfg.port, 1000);
    }

    #[test]
    fn dotted_set_nests() {
        let cfg = load(
            None,
            &[],
            &set(&[("db.pool_size", "10"), ("db.url", "override-db")]),
        )
        .unwrap();
        assert_eq!(
            cfg.db,
            Db {
                url: "override-db".into(),
                pool_size: 10
            }
        );
    }

    #[test]
    fn json_file_supported() {
        let file = fixture(
            "config.json",
            r#"{"host": "json", "port": 7000, "db": {"url": "json-db", "pool_size": 3}}"#,
        );
        assert_eq!(
            load(Some(&file), &[], &[]).unwrap(),
            Config {
                host: "json".into(),
                port: 7000,
                db: Db {
                    url: "json-db".into(),
                    pool_size: 3
                }
            }
        );
    }

    #[test]
    fn missing_file_errors() {
        let missing = std::env::temp_dir().join("aioverload-shared-no-such-file.toml");
        let err = load(Some(&missing), &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no-such-file"),
            "error should name the file: {msg}"
        );
    }

    #[test]
    fn unknown_extension_errors() {
        let file = fixture("unknown_extension.yaml", "host: yaml\n");
        let err = load(Some(&file), &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("yaml"),
            "error should name the extension: {msg}"
        );
    }

    #[test]
    fn type_mismatch_names_the_key() {
        let file = fixture("mismatch.toml", "port = \"not-a-number\"\n");
        let err = load(Some(&file), &[], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("port"),
            "error should name the offending key: {msg}"
        );
    }

    #[test]
    fn degenerate_set_key_errors_and_names_the_key() {
        for key in ["db..url", ".db", "db.", "a..b", ""] {
            let err = load(None, &[], &set(&[(key, "x")])).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(key),
                "error for --set key {key:?} should name it: {msg}"
            );
            assert!(
                msg.contains("invalid --set key"),
                "error should say the --set key is invalid: {msg}"
            );
        }
    }

    #[test]
    fn duplicate_set_last_wins() {
        let cfg = load(None, &[], &set(&[("port", "1000"), ("port", "2000")])).unwrap();
        assert_eq!(cfg.port, 2000, "later --set wins");
    }

    #[test]
    fn lowercase_prefixed_env_var_matches() {
        // figment Env prefix matching is case-insensitive, so is ours
        let cfg = load(None, &[("testapp_port", "1234")], &[]).unwrap();
        assert_eq!(cfg.port, 1234);
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Pinning {
        name: String,
        on: bool,
    }

    fn load_pinning(env: &[(&str, &str)], overrides: &[(String, String)]) -> SharedResult<Pinning> {
        load_with_env(
            ConfigRequest {
                file: None,
                env_prefix: "TESTAPP_",
                overrides,
            },
            env.iter().copied(),
        )
    }

    #[test]
    fn magic_values_pin_to_types() {
        // "10" parses to a number, which a String field rejects
        let err = load_pinning(&[("TESTAPP_NAME", "10")], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("name") && msg.contains("TESTAPP_NAME"),
            "error should name the key and its source: {msg}"
        );

        // lowercase "true" parses to a bool; uppercase "TRUE" stays a string and errors
        assert_eq!(
            load_pinning(&[("TESTAPP_ON", "true")], &[]).unwrap(),
            Pinning {
                name: "".into(),
                on: true
            }
        );
        let err = load_pinning(&[("TESTAPP_ON", "TRUE")], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("on") && msg.contains("TESTAPP_ON"),
            "TRUE must not parse as bool, error should name it: {msg}"
        );
    }

    #[test]
    fn env_sourced_type_error_names_the_env_var() {
        let err = load(None, &[("TESTAPP_PORT", "not-a-number")], &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("TESTAPP_PORT"),
            "error should name the applied env var: {msg}"
        );
        assert!(
            msg.contains("applied from"),
            "error should carry the applied-sources list: {msg}"
        );
    }
}
