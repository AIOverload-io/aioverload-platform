//! S3-compatible object storage for AiOverload services, via the
//! `object_store` crate (ADR-0008): endpoint, bucket, region, credentials and
//! `allow_http` come from the layered config, so run artifacts and session
//! exports land wherever the backend points — SeaweedFS by default, RustFS
//! or any S3-compatible endpoint — never in code. Enable with the `objects`
//! cargo feature (off by default).
//!
//! Embed [`ObjectStorageConfig`] as the `s3` section of the app's config
//! struct; the usual layering applies (`MYAPP_S3__ACCESS_KEY_ID=x` nests to
//! `s3.access_key_id`), then build the client with
//! [`ObjectStorageConfig::client`]. The client is
//! [`object_store::aws::AmazonS3`]: every `ObjectStore` operation works on it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::SharedResult;

/// The `s3` config section: one S3-compatible bucket and how to reach it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectStorageConfig {
    /// The S3 API endpoint override, e.g. `http://seaweedfs:8333` for the
    /// platform's SeaweedFS; unset means real AWS S3, addressed by region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// The bucket name. This config enforces a conservative subset of the S3
    /// bucket rules — 3-63 characters of lowercase letters, digits, dots and
    /// hyphens — enough to catch config mistakes (empty, spaces, slashes,
    /// uppercase); AWS's stricter edges (leading or trailing dots or hyphens,
    /// adjacent dots, reserved prefixes) are left to the backend to reject,
    /// because backends differ and the platform default (SeaweedFS) is laxer.
    /// Empty until configured — [`ObjectStorageConfig::client`] rejects it.
    #[serde(default)]
    pub bucket: String,
    /// The region used for signing; `object_store` defaults to `us-east-1`
    /// when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The static access key id; required, paired with `secret_access_key`.
    /// Empty until configured — [`ObjectStorageConfig::client`] rejects it.
    #[serde(default)]
    pub access_key_id: String,
    /// The static secret access key; required, paired with `access_key_id`.
    /// Empty until configured — [`ObjectStorageConfig::client`] rejects it.
    #[serde(default)]
    pub secret_access_key: String,
    /// Allow plain `http://` endpoints — the local SeaweedFS case; keep it
    /// false anywhere untrusted networks are involved. Building a client
    /// for an `http://` endpoint with this set emits one explicit boot
    /// warning: plaintext transport is a trusted-local-network posture,
    /// never a default.
    #[serde(default)]
    pub allow_http: bool,
    /// The KMS key id for server-side encryption (SSE-KMS), mapped onto
    /// `AmazonS3Builder::with_sse_kms_encryption` — where the backend
    /// supports it (SeaweedFS KMS, AWS), encryption at rest becomes a
    /// config line. A key id is an identifier, not a secret, but it is
    /// redacted in `Debug` like every credential-shaped value; empty means
    /// unset. Whether the backend actually encrypts is an infrastructure
    /// validation — no local test claims it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_kms_key_id: Option<String>,
}

// configs get debug-printed; the secret never renders
impl fmt::Debug for ObjectStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStorageConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &if self.secret_access_key.trim().is_empty() {
                    "(unset)"
                } else {
                    "(set)"
                },
            )
            .field("allow_http", &self.allow_http)
            .field(
                "sse_kms_key_id",
                &if trimmed(&self.sse_kms_key_id).is_none() {
                    "(unset)"
                } else {
                    "(set)"
                },
            )
            .finish()
    }
}

impl ObjectStorageConfig {
    /// Build the S3-compatible client for this configuration: an
    /// [`object_store::aws::AmazonS3`] usable through the `ObjectStore` trait.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration is incomplete or invalid —
    /// empty bucket or credentials, an endpoint without a scheme or host, an
    /// `http://` endpoint without `allow_http` — or when `object_store`
    /// rejects the resolved target. Failing at boot, not at the first
    /// request, is the point.
    pub fn client(&self) -> SharedResult<object_store::aws::AmazonS3> {
        self.resolve()?.build()
    }

    /// Validate and map onto the builder inputs. Pure, so the mapping is
    /// unit-tested without touching the network. Checks run in field order:
    /// bucket, endpoint, credentials.
    fn resolve(&self) -> SharedResult<S3Target> {
        let bucket = valid_bucket(&self.bucket)?;
        let endpoint = validated_endpoint(&self.endpoint, self.allow_http)?;
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(
                "the S3 credentials are incomplete: s3.access_key_id and s3.secret_access_key must both be set"
                    .into(),
            );
        }
        Ok(S3Target {
            bucket,
            endpoint,
            region: trimmed(&self.region),
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            allow_http: self.allow_http,
            sse_kms_key_id: trimmed(&self.sse_kms_key_id),
        })
    }
}

/// The bucket name, trimmed, when it satisfies the subset of the S3 rules
/// this config enforces: 3-63 characters of lowercase letters, digits, dots
/// and hyphens. Deliberately not enforced: AWS's stricter edges (leading or
/// trailing dots or hyphens, adjacent dots, reserved prefixes) — backends
/// differ, and the charset check already catches the silent misrouting of a
/// bucket containing `/`. [`ObjectStorageConfig::bucket`] states the same
/// contract.
fn valid_bucket(bucket: &str) -> SharedResult<String> {
    let bucket = bucket.trim();
    let charset = bucket
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    if !charset || !(3..=63).contains(&bucket.len()) {
        return Err(format!(
            "invalid S3 bucket name {bucket:?}: 3-63 characters of lowercase letters, digits, dots and hyphens"
        )
        .into());
    }
    Ok(bucket.to_string())
}

/// The endpoint override, trimmed, when it names an `http(s)://` host — and
/// only an `http://` one when `allow_http` is set. `object_store` checks the
/// scheme at request time; checking here moves the failure to boot.
fn validated_endpoint(endpoint: &Option<String>, allow_http: bool) -> SharedResult<Option<String>> {
    let Some(endpoint) = trimmed(endpoint) else {
        return Ok(None);
    };
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return Err(format!(
            "invalid S3 endpoint {endpoint:?}: it must start with http:// or https://"
        )
        .into());
    };
    if !matches!(scheme, "http" | "https") {
        return Err(format!(
            "invalid S3 endpoint {endpoint:?}: it must start with http:// or https://"
        )
        .into());
    }
    if rest.trim_matches('/').is_empty() {
        return Err(format!("invalid S3 endpoint {endpoint:?}: the host is missing").into());
    }
    if scheme == "http" && !allow_http {
        return Err(format!(
            "the S3 endpoint {endpoint:?} uses plain http; set s3.allow_http = true (local SeaweedFS) or serve https"
        )
        .into());
    }
    Ok(Some(endpoint))
}

/// Some non-empty, whitespace-trimmed copy of `value`, mirroring the layering
/// where an empty string means unset.
fn trimmed(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// The validated inputs handed to `AmazonS3Builder`, one field per builder
/// concern, so the config-to-builder mapping is a testable pure step.
struct S3Target {
    bucket: String,
    endpoint: Option<String>,
    region: Option<String>,
    access_key_id: String,
    secret_access_key: String,
    allow_http: bool,
    sse_kms_key_id: Option<String>,
}

impl S3Target {
    /// The store URL identifying the bucket. `object_store` 0.14 takes the
    /// bucket from the URL (`with_url("s3://bucket")` — it rejects plain
    /// `http://` URLs there); a custom endpoint rides on `with_endpoint`.
    fn url(&self) -> String {
        format!("s3://{}", self.bucket)
    }

    /// Build the client; offline — `object_store` builds without contacting
    /// the backend, the first request does.
    fn build(&self) -> SharedResult<object_store::aws::AmazonS3> {
        if self.allow_http
            && self
                .endpoint
                .as_deref()
                .is_some_and(|endpoint| endpoint.starts_with("http://"))
        {
            crate::tracing::warn!(
                "plaintext S3 transport is enabled (s3.allow_http = true with an http:// endpoint); use only on a trusted local network"
            );
        }
        let mut builder = object_store::aws::AmazonS3Builder::new().with_url(self.url());
        if let Some(endpoint) = &self.endpoint {
            builder = builder.with_endpoint(endpoint);
        }
        if let Some(region) = &self.region {
            builder = builder.with_region(region);
        }
        if let Some(kms_key_id) = &self.sse_kms_key_id {
            builder = builder.with_sse_kms_encryption(kms_key_id);
        }
        builder
            .with_access_key_id(&self.access_key_id)
            .with_secret_access_key(&self.secret_access_key)
            .with_allow_http(self.allow_http)
            .build()
            .map_err(|error| {
                format!(
                    "building the S3 client for bucket {:?} failed: {error}",
                    self.bucket
                )
                .into()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, ConfigRequest};
    use serde::de::DeserializeOwned;

    fn config() -> ObjectStorageConfig {
        ObjectStorageConfig {
            endpoint: Some("http://seaweedfs:8333".to_string()),
            bucket: "artifacts".to_string(),
            region: Some("us-east-1".to_string()),
            access_key_id: "key-id".to_string(),
            secret_access_key: "hunter2".to_string(),
            allow_http: true,
            sse_kms_key_id: None,
        }
    }

    #[test]
    fn mapping_reaches_the_builder_inputs() {
        let target = config().resolve().unwrap();
        assert_eq!(target.url(), "s3://artifacts");
        assert_eq!(target.endpoint.as_deref(), Some("http://seaweedfs:8333"));
        assert_eq!(target.region.as_deref(), Some("us-east-1"));
        assert_eq!(target.access_key_id, "key-id");
        assert_eq!(target.secret_access_key, "hunter2");
        assert!(target.allow_http);
        assert_eq!(target.sse_kms_key_id, None);
    }

    #[test]
    fn sse_kms_key_id_maps_and_empty_means_unset() {
        let mut config = config();
        config.sse_kms_key_id = Some("arn:aws:kms:us-east-1:123456789012:key/platform".to_string());
        let target = config.resolve().unwrap();
        assert_eq!(
            target.sse_kms_key_id.as_deref(),
            Some("arn:aws:kms:us-east-1:123456789012:key/platform"),
            "the key id reaches the builder inputs"
        );
        // the client builds offline with the SSE-KMS option set
        config.client().unwrap();
        // empty and whitespace-only mean unset — no SSE option is mapped
        for empty in ["", "   "] {
            let mut config = config.clone();
            config.sse_kms_key_id = Some(empty.to_string());
            let target = config.resolve().unwrap();
            assert_eq!(target.sse_kms_key_id, None, "{empty:?} means unset");
        }
        // the env layering reaches the field like every other s3 key
        #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
        struct AppConfig {
            #[serde(default)]
            s3: ObjectStorageConfig,
        }
        let loaded: AppConfig = config::load_with_env(
            ConfigRequest {
                file: None,
                env_prefix: "MYAPP_",
                overrides: &[],
            },
            [("MYAPP_S3__SSE_KMS_KEY_ID", "key-id-123")],
        )
        .unwrap();
        assert_eq!(loaded.s3.sse_kms_key_id.as_deref(), Some("key-id-123"));
    }

    #[test]
    fn endpoint_unset_targets_aws_by_region() {
        let mut config = config();
        config.endpoint = None;
        let target = config.resolve().unwrap();
        assert_eq!(target.endpoint, None, "no override: AWS by region");
        assert_eq!(target.url(), "s3://artifacts");
    }

    #[test]
    fn whitespace_and_empty_mean_unset() {
        let mut config = config();
        config.endpoint = Some("   ".to_string());
        config.region = Some("".to_string());
        let target = config.resolve().unwrap();
        assert_eq!(target.endpoint, None);
        assert_eq!(target.region, None);
    }

    #[test]
    fn https_endpoint_does_not_need_allow_http() {
        let mut config = config();
        config.endpoint = Some("https://s3.example.internal".to_string());
        config.allow_http = false;
        let target = config.resolve().unwrap();
        assert_eq!(
            target.endpoint.as_deref(),
            Some("https://s3.example.internal")
        );
    }

    #[test]
    fn bad_bucket_names_rejected() {
        for bucket in [
            "",
            "ab",
            &"a".repeat(64),
            "Bucket",
            "my/bucket",
            "my bucket",
        ] {
            let mut config = config();
            config.bucket = bucket.to_string();
            let error = config.client().unwrap_err().to_string();
            assert!(
                error.contains("bucket"),
                "the error should name the bucket for {bucket:?}: {error}"
            );
        }
    }

    /// Pins the subset's lax edges the docs state: AWS's stricter rules are
    /// the backend's to enforce, not this config's — these would fail on real
    /// AWS but must resolve here.
    #[test]
    fn lax_bucket_edges_are_accepted() {
        for bucket in ["-abc", "abc-", "a..c", "a.b."] {
            let mut config = config();
            config.bucket = bucket.to_string();
            assert_eq!(
                config.resolve().unwrap().bucket,
                bucket,
                "{bucket} is within the enforced subset and must be accepted"
            );
        }
    }

    #[test]
    fn bad_endpoints_rejected() {
        for endpoint in ["seaweedfs:8333", "ftp://seaweedfs:8333", "http://"] {
            let mut config = config();
            config.endpoint = Some(endpoint.to_string());
            let error = config.client().unwrap_err().to_string();
            assert!(
                error.contains("endpoint"),
                "the error should name the endpoint for {endpoint:?}: {error}"
            );
        }
    }

    #[test]
    fn http_endpoint_requires_allow_http() {
        let mut config = config();
        config.allow_http = false;
        let error = config.client().unwrap_err().to_string();
        assert!(
            error.contains("allow_http"),
            "the error should point at allow_http: {error}"
        );
    }

    #[test]
    fn credentials_must_come_in_pairs() {
        for (key, secret) in [("key-id", ""), ("", "hunter2")] {
            let mut config = config();
            config.access_key_id = key.to_string();
            config.secret_access_key = secret.to_string();
            let error = config.client().unwrap_err().to_string();
            assert!(
                error.contains("access_key_id") && error.contains("secret_access_key"),
                "the error should name both credential fields: {error}"
            );
        }
    }

    #[test]
    fn client_builds_from_a_valid_local_config() {
        // object_store builds the client without contacting the backend
        config().client().unwrap();
    }

    #[test]
    fn default_config_is_rejected_not_served() {
        let error = ObjectStorageConfig::default()
            .client()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("bucket"),
            "the error should fail on the bucket first: {error}"
        );
    }

    #[test]
    fn debug_redacts_the_secret() {
        let rendered = format!("{:?}", config());
        assert!(
            !rendered.contains("hunter2"),
            "the secret must never render: {rendered}"
        );
        assert!(rendered.contains("(set)"));
        let unset = format!("{:?}", ObjectStorageConfig::default());
        assert!(unset.contains("(unset)"));
        // the KMS key id is an identifier, not a secret — but it never
        // renders either, like every credential-shaped value
        let mut config = config();
        config.sse_kms_key_id = Some("key-id-123".to_string());
        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains("key-id-123"),
            "the KMS key id must never render: {rendered}"
        );
    }

    /// The log capture of the warning test: a `MakeWriter` over a shared
    /// buffer, scoped with `tracing::subscriber::with_default` so the
    /// capture is deterministic and the global subscriber untouched.
    #[derive(Clone, Default)]
    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogCapture {
        /// The captured bytes as a string.
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
        }
    }

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// Runs `f` with a capturing subscriber and returns what it logged.
    fn captured(f: impl FnOnce()) -> String {
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        capture.contents()
    }

    #[test]
    fn the_allow_http_warning_fires_only_for_plaintext() {
        // plaintext endpoint + allow_http: the explicit boot warning fires
        let logs = captured(|| {
            config().client().expect("the local config builds");
        });
        assert!(
            logs.contains("plaintext S3 transport is enabled"),
            "the warning names the posture: {logs}"
        );
        // an https endpoint never warns, allow_http or not
        for allow_http in [false, true] {
            let logs = captured(|| {
                let mut config = config();
                config.endpoint = Some("https://s3.example.internal".to_string());
                config.allow_http = allow_http;
                config.client().expect("the https config builds");
            });
            assert!(
                !logs.contains("plaintext S3 transport"),
                "https never warns (allow_http = {allow_http}): {logs}"
            );
        }
        // no endpoint override (real AWS by region) never warns
        let logs = captured(|| {
            let mut config = config();
            config.endpoint = None;
            config.client().expect("the AWS config builds");
        });
        assert!(
            !logs.contains("plaintext S3 transport"),
            "no http endpoint, no warning: {logs}"
        );
    }

    /// The env override names the README documents, end to end through the
    /// shared layered config.
    #[test]
    fn env_overrides_reach_the_s3_section() {
        #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
        struct AppConfig {
            #[serde(default)]
            s3: ObjectStorageConfig,
        }

        fn load<T: DeserializeOwned>(env: &[(&str, &str)]) -> SharedResult<T> {
            config::load_with_env(
                ConfigRequest {
                    file: None,
                    env_prefix: "MYAPP_",
                    overrides: &[],
                },
                env.iter().copied(),
            )
        }

        let loaded: AppConfig = load(&[
            ("MYAPP_S3__ENDPOINT", "http://seaweedfs:8333"),
            ("MYAPP_S3__BUCKET", "artifacts"),
            ("MYAPP_S3__REGION", "us-east-1"),
            ("MYAPP_S3__ACCESS_KEY_ID", "key-id"),
            ("MYAPP_S3__SECRET_ACCESS_KEY", "hunter2"),
            ("MYAPP_S3__ALLOW_HTTP", "true"),
        ])
        .unwrap();
        assert_eq!(loaded.s3, config());
    }
}
