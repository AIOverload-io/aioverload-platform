//! Scoped NATS credentials: a fresh nkey plus an account JWT whose subject
//! permissions come from the principal's scopes.
//!
//! Transport permissions derive from IAM, never from a second system: to mint
//! credentials for a principal is to compute the NATS subjects its scopes
//! grant (the host maps scopes to subjects as data) and to sign an account
//! JWT allowing exactly those subjects, paired with the account's own nkey
//! seed in the standard NATS credentials file layout — ready for
//! [`aioverload_events::bus::BusOptions::with_credentials_file`].
//!
//! The minted account JWT is self-signed (issuer = subject = the fresh account
//! key), which is the shape standalone and resolver-mode deployments accept;
//! when the platform runs an operator-resolver NATS, an operator signing key
//! plugs in behind this same mint without changing consumers.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use chrono::{DateTime, Utc};
use nkeys::KeyPair;
use serde_json::json;
use uuid::Uuid;

use crate::SharedResult;

/// The subject permissions of a principal, as derived from its scopes: what
/// it may publish and subscribe to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NatsScope {
    /// Subjects the principal may publish on (wildcards allowed).
    pub publish: Vec<String>,
    /// Subjects the principal may subscribe to (wildcards allowed).
    pub subscribe: Vec<String>,
}

impl NatsScope {
    /// A scope with no subjects: everything denies.
    #[must_use]
    pub fn empty() -> Self {
        NatsScope::default()
    }

    /// Whether neither direction grants anything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.publish.is_empty() && self.subscribe.is_empty()
    }

    /// Adds a publish subject.
    #[must_use]
    pub fn publishing(mut self, subject: impl Into<String>) -> Self {
        self.publish.push(subject.into());
        self
    }

    /// Adds a subscribe subject.
    #[must_use]
    pub fn subscribing(mut self, subject: impl Into<String>) -> Self {
        self.subscribe.push(subject.into());
        self
    }
}

/// Minted NATS credentials: the artifacts plus the ready-to-use credentials
/// file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsCredentials {
    /// The account's public key (nkey, `AD...`-style).
    pub account_public_key: String,
    /// The account's nkey seed (`SA...`): the private identity, shown once.
    pub account_seed: String,
    /// The account JWT with the principal's subject permissions.
    pub account_jwt: String,
    /// The standard NATS credentials file content (JWT + seed), ready for
    /// `credentials_file`.
    pub credentials_file: String,
    /// When the credentials expire.
    pub expires_at: DateTime<Utc>,
}

/// Mints one scoped credentials set.
///
/// # Errors
///
/// Returns an error when the account nkey or the JWT signature cannot be
/// produced — never a partial credential.
pub fn mint(principal_id: Uuid, scope: &NatsScope, ttl: Duration) -> SharedResult<NatsCredentials> {
    let account = KeyPair::new_account();
    let account_public_key = account.public_key();
    let account_seed = account
        .seed()
        .map_err(|e| format!("failed to render the account nkey seed: {e}"))?;

    let issued_at = Utc::now();
    let expires_at = issued_at
        + chrono::Duration::from_std(ttl)
            .map_err(|e| format!("the requested credentials ttl is out of range: {e}"))?;
    let claims = json!({
        "sub": account_public_key,
        "iss": account_public_key,
        "iat": issued_at.timestamp(),
        "exp": expires_at.timestamp(),
        "jti": Uuid::now_v7().to_string(),
        "nats": {
            "type": "account",
            "pub": { "allow": scope.publish, "deny": [] },
            "sub": { "allow": scope.subscribe, "deny": [] },
            "limits": { "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1, "wildcards": true },
            "version": 2,
        },
        "principal_id": principal_id.to_string(),
    });

    let header = json!({ "typ": "JWT", "alg": "ed25519-nkey" });
    let signing_input = format!("{}.{}", encode_segment(&header), encode_segment(&claims));
    let signature = account
        .sign(signing_input.as_bytes())
        .map_err(|e| format!("failed to sign the account JWT: {e}"))?;
    let account_jwt = format!("{signing_input}.{}", BASE64URL.encode(signature));

    let credentials_file = format!(
        "-----BEGIN NATS ACCOUNT JWT-----\n{account_jwt}\n------END NATS ACCOUNT JWT------\n\n\
         ************************* IMPORTANT *************************\n\
         NKEY Seed printed below can be used to sign and prove identity.\n\
         NKEYs are sensitive and should be treated as secrets.\n\n\
         -----BEGIN ACCOUNT NKEY SEED-----\n{account_seed}\n------END ACCOUNT NKEY SEED------\n\
         -------------------------------------------------------------\n"
    );

    Ok(NatsCredentials {
        account_public_key,
        account_seed,
        account_jwt,
        credentials_file,
        expires_at,
    })
}

/// Decodes a JWT's claims without verifying — for tests, tooling and audit
/// display; verification is the server's job.
///
/// # Errors
///
/// Returns an error when the string is not a three-segment JWT with
/// base64url-claimable segments.
pub fn decode_jwt_claims(jwt: &str) -> SharedResult<serde_json::Value> {
    let mut segments = jwt.split('.');
    segments
        .next()
        .ok_or_else(|| "the JWT has no header".to_string())?;
    let claims = segments
        .next()
        .ok_or_else(|| "the JWT has no claims".to_string())?;
    let decoded = BASE64URL
        .decode(claims)
        .map_err(|e| format!("the JWT claims are not valid base64url: {e}"))?;
    serde_json::from_slice(&decoded)
        .map_err(|e| format!("the JWT claims are not valid JSON: {e}").into())
}

/// Encodes one JWT segment.
fn encode_segment(value: &serde_json::Value) -> String {
    BASE64URL.encode(value.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_credentials_have_the_standard_layout() -> SharedResult<()> {
        let scope = NatsScope::empty()
            .publishing("iam.v0.audit.>")
            .subscribing("sandbox.v0.>");
        let credentials = mint(Uuid::now_v7(), &scope, Duration::from_secs(3600))?;

        assert!(credentials.account_public_key.starts_with('A'));
        assert!(credentials.account_seed.starts_with("SA"));
        assert!(credentials.account_jwt.split('.').count() == 3);
        assert!(
            credentials
                .credentials_file
                .contains("-----BEGIN NATS ACCOUNT JWT-----")
        );
        assert!(
            credentials
                .credentials_file
                .contains("-----BEGIN ACCOUNT NKEY SEED-----")
        );
        assert!(
            credentials
                .credentials_file
                .contains(&credentials.account_jwt)
        );
        assert!(
            credentials
                .credentials_file
                .contains(&credentials.account_seed)
        );
        Ok(())
    }

    #[test]
    fn the_jwt_carries_the_scoped_subjects() -> SharedResult<()> {
        let scope = NatsScope::empty()
            .publishing("sandbox.v0.env.created")
            .subscribing("_INBOX.>");
        let credentials = mint(Uuid::now_v7(), &scope, Duration::from_secs(600))?;
        let claims = decode_jwt_claims(&credentials.account_jwt)?;

        assert_eq!(claims["nats"]["type"], "account");
        assert_eq!(claims["sub"], credentials.account_public_key.as_str());
        assert_eq!(claims["iss"], credentials.account_public_key.as_str());
        assert_eq!(
            claims["nats"]["pub"]["allow"],
            json!(["sandbox.v0.env.created"])
        );
        assert_eq!(claims["nats"]["sub"]["allow"], json!(["_INBOX.>"]));
        assert_eq!(claims["nats"]["pub"]["deny"], json!([]));
        assert_eq!(claims["nats"]["limits"]["wildcards"], json!(true));
        Ok(())
    }

    #[test]
    fn the_jwt_signature_verifies_against_the_account_key() -> SharedResult<()> {
        let credentials = mint(
            Uuid::now_v7(),
            &NatsScope::empty().publishing("iam.v0.audit.>"),
            Duration::from_secs(60),
        )?;
        let mut segments = credentials.account_jwt.split('.');
        let header = segments.next().unwrap_or_default().to_string();
        let claims = segments.next().unwrap_or_default().to_string();
        let signature = segments
            .next()
            .ok_or_else(|| "the JWT has no signature".to_string())?;
        let signing_input = format!("{header}.{claims}");

        let account = KeyPair::from_public_key(&credentials.account_public_key)?;
        let decoded_signature = BASE64URL
            .decode(signature)
            .map_err(|e| format!("the signature is not valid base64url: {e}"))?;
        account
            .verify(signing_input.as_bytes(), &decoded_signature)
            .map_err(|e| format!("the account JWT signature must verify: {e}"))?;
        Ok(())
    }

    #[test]
    fn the_seed_matches_the_public_key() -> SharedResult<()> {
        let credentials = mint(Uuid::now_v7(), &NatsScope::empty(), Duration::from_secs(60))?;
        let from_seed = KeyPair::from_seed(&credentials.account_seed)?;
        assert_eq!(from_seed.public_key(), credentials.account_public_key);
        Ok(())
    }

    #[test]
    fn expiry_rides_the_claims() -> SharedResult<()> {
        let credentials = mint(
            Uuid::now_v7(),
            &NatsScope::empty(),
            Duration::from_secs(120),
        )?;
        let claims = decode_jwt_claims(&credentials.account_jwt)?;
        let exp = claims["exp"].as_i64().unwrap_or_default();
        let expected = credentials.expires_at.timestamp();
        assert_eq!(exp, expected);
        assert!(exp > Utc::now().timestamp());
        Ok(())
    }

    #[test]
    fn each_mint_produces_a_fresh_identity() -> SharedResult<()> {
        let scope = NatsScope::empty();
        let first = mint(Uuid::now_v7(), &scope, Duration::from_secs(60))?;
        let second = mint(Uuid::now_v7(), &scope, Duration::from_secs(60))?;
        assert_ne!(first.account_seed, second.account_seed);
        assert_ne!(first.account_jwt, second.account_jwt);
        Ok(())
    }

    #[test]
    fn decoding_rejects_garbage() {
        assert!(decode_jwt_claims("not-a-jwt").is_err());
        assert!(decode_jwt_claims("a.b").is_err());
        assert!(decode_jwt_claims("a.!!").is_err());
    }
}
