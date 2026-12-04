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
//! The legacy [`mint`] produces a self-signed account JWT (issuer = subject =
//! the fresh account key), the shape standalone deployments accept; it is kept
//! as the rejection control while servers run without an operator. For
//! operator-mode servers (trusted operator, full account resolver) [`mint_user`]
//! produces the accepted shape: a `type: user` JWT signed by the account's
//! signing key, with the same scoped subject allow lists and a bounded expiry.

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
///
/// The legacy self-signed shape, kept as the rejection control while servers
/// run without an operator (ADR-0021): an operator-mode server refuses it at
/// CONNECT. The seed, the JWT and the credentials file are bearer material and
/// never appear in [`Debug`](std::fmt::Debug).
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for NatsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsCredentials")
            .field("account_public_key", &self.account_public_key)
            .field("account_seed", &"<redacted>")
            .field("account_jwt", &"<redacted>")
            .field("credentials_file", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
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

/// The user identity a [`mint_user`] call binds the JWT to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserIdentity<'a> {
    /// Generate a fresh user nkey (provisioning).
    Fresh,
    /// Reuse the user nkey behind this seed (`SU...`) — the seed is returned
    /// again so the caller can hand the pair over.
    Seed(&'a str),
    /// Bind the JWT to this user nkey public key (`U...`) without ever
    /// touching a seed: the renewal path, where the holder keeps its seed and
    /// IAM only re-signs the identity (the binding stores the public key,
    /// never the seed).
    Public(&'a str),
}

/// Minted user credentials for an operator-mode (account-resolver) NATS
/// server: a user JWT signed by the account's signing key, paired — at
/// provisioning time — with the user nkey seed that signs the server nonce at
/// connect.
///
/// Unlike [`NatsCredentials`] (the legacy self-signed account shape, kept as
/// the rejection control while deployments run without an operator), this is
/// the shape a trusted-operator server accepts: `type: user`, issued by the
/// account's signing key for the account, with the principal's exact subject
/// allow lists and a bounded expiry.
#[derive(Clone, PartialEq, Eq)]
pub struct NatsUserCredentials {
    /// The user nkey public key (`U...`): the JWT subject. Stable across
    /// renewals — the renewal path binds the same public key.
    pub user_public_key: String,
    /// The user nkey seed (`SU...`): signs the server nonce. Present at
    /// provisioning only — a renewal ([`UserIdentity::Public`]) never sees it.
    /// Shown once, never logged, redacted from [`Debug`](std::fmt::Debug).
    pub user_seed: Option<String>,
    /// The user JWT: `type: user`, `iss` the account signing key,
    /// `nats.issuer_account` the account, the scoped subject allow lists,
    /// explicit unlimited connection limits and `exp`. A bearer artifact,
    /// redacted from [`Debug`](std::fmt::Debug).
    pub user_jwt: String,
    /// When the user JWT expires.
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for NatsUserCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsUserCredentials")
            .field("user_public_key", &self.user_public_key)
            .field("user_seed", &self.user_seed.as_ref().map(|_| "<redacted>"))
            .field("user_jwt", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Mints one user credential set signed by an account's signing key.
///
/// `account_public_key` is the account the user belongs to (carried as
/// `nats.issuer_account`), `account_signing_seed` the account's signing key
/// (`iss`; an account-type nkey registered in the account JWT's
/// `signing_keys`). `user` picks the identity: fresh at provisioning, the
/// stable public key at renewal.
///
/// # Errors
///
/// Returns an error when any key is not the expected nkey type, or when the
/// JWT cannot be signed — never a partial credential, and no error message
/// contains a seed.
pub fn mint_user(
    principal_id: Uuid,
    account_public_key: &str,
    account_signing_seed: &str,
    user: UserIdentity<'_>,
    scope: &NatsScope,
    ttl: Duration,
) -> SharedResult<NatsUserCredentials> {
    let account = KeyPair::from_public_key(account_public_key)
        .map_err(|e| format!("the account public key is not a valid nkey: {e}"))?;
    if !account.public_key().starts_with('A') {
        return Err("the account public key is not an account nkey".into());
    }
    let signing_key = KeyPair::from_seed(account_signing_seed)
        .map_err(|e| format!("the account signing seed is not a valid nkey seed: {e}"))?;
    let signing_public_key = signing_key.public_key();
    if !signing_public_key.starts_with('A') {
        return Err("the account signing key is not an account nkey".into());
    }
    let (user_public_key, user_seed) = match user {
        UserIdentity::Fresh => {
            let user = KeyPair::new_user();
            let public_key = user.public_key();
            let seed = user
                .seed()
                .map_err(|e| format!("failed to render the user nkey seed: {e}"))?;
            (public_key, Some(seed))
        }
        UserIdentity::Seed(seed) => {
            let user = KeyPair::from_seed(seed)
                .map_err(|e| format!("the user seed is not a valid nkey seed: {e}"))?;
            let public_key = user.public_key();
            if !public_key.starts_with('U') {
                return Err("the user seed is not a user nkey".into());
            }
            let seed = user
                .seed()
                .map_err(|e| format!("failed to render the user nkey seed: {e}"))?;
            (public_key, Some(seed))
        }
        UserIdentity::Public(public_key) => {
            let user = KeyPair::from_public_key(public_key)
                .map_err(|e| format!("the user public key is not a valid nkey: {e}"))?;
            if !user.public_key().starts_with('U') {
                return Err("the user public key is not a user nkey".into());
            }
            (user.public_key(), None)
        }
    };

    let issued_at = Utc::now();
    let expires_at = issued_at
        + chrono::Duration::from_std(ttl)
            .map_err(|e| format!("the requested credentials ttl is out of range: {e}"))?;
    let claims = json!({
        "sub": user_public_key,
        "iss": signing_public_key,
        "iat": issued_at.timestamp(),
        "exp": expires_at.timestamp(),
        "jti": Uuid::now_v7().to_string(),
        "nats": {
            "type": "user",
            // The account the signing key belongs to; the server resolves the
            // account from this claim when `iss` is a signing key.
            "issuer_account": account_public_key,
            "pub": { "allow": scope.publish, "deny": [] },
            "sub": { "allow": scope.subscribe, "deny": [] },
            // Explicit unlimited limits, flat in the `nats` object as nsc
            // renders them: the server copies a user JWT's limits verbatim
            // onto the connection, so absent keys decode to zero and deny
            // every publish and subscription.
            "subs": -1,
            "data": -1,
            "payload": -1,
            "version": 2,
        },
        "principal_id": principal_id.to_string(),
    });

    let header = json!({ "typ": "JWT", "alg": "ed25519-nkey" });
    let signing_input = format!("{}.{}", encode_segment(&header), encode_segment(&claims));
    let signature = signing_key
        .sign(signing_input.as_bytes())
        .map_err(|e| format!("failed to sign the user JWT: {e}"))?;
    let user_jwt = format!("{signing_input}.{}", BASE64URL.encode(signature));

    Ok(NatsUserCredentials {
        user_public_key,
        user_seed,
        user_jwt,
        expires_at,
    })
}

/// The domain separator of the deployment-credential renewal proof (ADR-0021
/// §4): the signed bytes can never be mistaken for a NATS nonce signature or
/// any other platform signature.
const RENEWAL_DOMAIN: &str = "aioverload-deployment-renew";

/// The exact bytes a deployment credential renewal signs: the domain
/// separator, the deployment id and the caller's unix timestamp, one per
/// line. The holder signs them with the stable user seed; the server verifies
/// against the binding's public key.
#[must_use]
pub fn renewal_signing_input(deployment_id: Uuid, timestamp: i64) -> String {
    format!("{RENEWAL_DOMAIN}\n{deployment_id}\n{timestamp}")
}

/// Verifies a renewal possession proof: `signature` (base64url, as produced
/// by [`sign_renewal_proof`]) must verify against `user_public_key` over
/// [`renewal_signing_input`]. Timestamp freshness is the caller's check —
/// this proves possession of the stable seed, nothing else.
///
/// # Errors
///
/// Returns an error when the public key or the signature does not parse, or
/// when the signature does not verify — the messages never echo the proof.
pub fn verify_renewal_proof(
    user_public_key: &str,
    deployment_id: Uuid,
    timestamp: i64,
    signature: &str,
) -> SharedResult<()> {
    let user = KeyPair::from_public_key(user_public_key)
        .map_err(|e| format!("the user public key is not a valid nkey: {e}"))?;
    let signature = BASE64URL
        .decode(signature)
        .map_err(|e| format!("the renewal signature is not valid base64url: {e}"))?;
    user.verify(
        renewal_signing_input(deployment_id, timestamp).as_bytes(),
        &signature,
    )
    .map_err(|_| "the renewal signature does not verify against the bound user key".to_string())?;
    Ok(())
}

/// Signs a renewal proof with the stable user seed — the client half of
/// [`verify_renewal_proof`], exposed so holders (the bridge renewal loop,
/// tests) build exactly the bytes the server verifies.
///
/// # Errors
///
/// Returns an error when the seed is not a valid user nkey seed or the
/// signature cannot be produced.
pub fn sign_renewal_proof(
    user_seed: &str,
    deployment_id: Uuid,
    timestamp: i64,
) -> SharedResult<String> {
    let user = KeyPair::from_seed(user_seed)
        .map_err(|e| format!("the user seed is not a valid nkey seed: {e}"))?;
    if !user.public_key().starts_with('U') {
        return Err("the user seed is not a user nkey".into());
    }
    let signature = user
        .sign(renewal_signing_input(deployment_id, timestamp).as_bytes())
        .map_err(|e| format!("failed to sign the renewal proof: {e}"))?;
    Ok(BASE64URL.encode(signature))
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

    #[test]
    fn a_user_mint_carries_the_operator_mode_shape() -> SharedResult<()> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        let scope = NatsScope::empty()
            .publishing("bridge.v0.deployment.>.evt.>")
            .subscribing("bridge.v0.deployment.>.cmd.>");
        let credentials = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Fresh,
            &scope,
            Duration::from_secs(900),
        )?;

        assert!(credentials.user_public_key.starts_with('U'));
        let seed = credentials
            .user_seed
            .as_deref()
            .expect("a provisioning mint returns the seed");
        assert!(seed.starts_with("SU"));
        let claims = decode_jwt_claims(&credentials.user_jwt)?;
        assert_eq!(claims["nats"]["type"], "user");
        assert_eq!(claims["sub"], credentials.user_public_key.as_str());
        assert_eq!(claims["iss"], signing_key.public_key().as_str());
        assert_eq!(
            claims["nats"]["issuer_account"],
            account.public_key().as_str()
        );
        assert!(
            claims.get("iss_account").is_none(),
            "the account claim rides inside the nats object as issuer_account"
        );
        assert_eq!(
            claims["nats"]["pub"]["allow"],
            json!(["bridge.v0.deployment.>.evt.>"])
        );
        assert_eq!(
            claims["nats"]["sub"]["allow"],
            json!(["bridge.v0.deployment.>.cmd.>"])
        );
        assert_eq!(claims["nats"]["pub"]["deny"], json!([]));
        assert_eq!(claims["nats"]["subs"], json!(-1));
        assert_eq!(claims["nats"]["data"], json!(-1));
        assert_eq!(claims["nats"]["payload"], json!(-1));
        assert_eq!(claims["exp"], credentials.expires_at.timestamp());
        Ok(())
    }

    #[test]
    fn a_user_mint_signature_verifies_against_the_signing_key() -> SharedResult<()> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        let credentials = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Fresh,
            &NatsScope::empty(),
            Duration::from_secs(60),
        )?;
        let mut segments = credentials.user_jwt.split('.');
        let header = segments.next().unwrap_or_default().to_string();
        let claims = segments.next().unwrap_or_default().to_string();
        let signature = segments
            .next()
            .ok_or_else(|| "the JWT has no signature".to_string())?;
        let signing_input = format!("{header}.{claims}");

        let verifier = KeyPair::from_public_key(&signing_key.public_key())?;
        let decoded_signature = BASE64URL
            .decode(signature)
            .map_err(|e| format!("the signature is not valid base64url: {e}"))?;
        verifier
            .verify(signing_input.as_bytes(), &decoded_signature)
            .map_err(|e| format!("the user JWT signature must verify: {e}"))?;
        Ok(())
    }

    #[test]
    fn a_user_mint_keeps_the_user_identity_stable_across_renewals() -> SharedResult<()> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        let scope = NatsScope::empty();
        let first = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Fresh,
            &scope,
            Duration::from_secs(60),
        )?;
        let first_seed = first.user_seed.clone().expect("the provisioning seed");
        let renewed = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Seed(&first_seed),
            &scope,
            Duration::from_secs(60),
        )?;
        assert_eq!(first.user_public_key, renewed.user_public_key);
        assert_eq!(renewed.user_seed.as_deref(), Some(first_seed.as_str()));
        assert_ne!(first.user_jwt, renewed.user_jwt);

        // The renewal path binds the public key alone — no seed anywhere.
        let rebound = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Public(&first.user_public_key),
            &scope,
            Duration::from_secs(60),
        )?;
        assert_eq!(first.user_public_key, rebound.user_public_key);
        assert_eq!(
            rebound.user_seed, None,
            "a public-key renewal never sees a seed"
        );
        assert_ne!(first.user_jwt, rebound.user_jwt);

        let fresh = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Fresh,
            &scope,
            Duration::from_secs(60),
        )?;
        assert_ne!(first.user_public_key, fresh.user_public_key);
        Ok(())
    }

    #[test]
    fn a_user_mint_rejects_wrong_key_types_without_leaking_seeds() -> SharedResult<()> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        let user = KeyPair::new_user();
        let signing_seed = signing_key.seed()?;
        let user_seed = user.seed()?;

        // A user seed is not a signing key.
        let error = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &user_seed,
            UserIdentity::Fresh,
            &NatsScope::empty(),
            Duration::from_secs(60),
        )
        .expect_err("a user seed must not sign");
        assert!(error.to_string().contains("not an account nkey"), "{error}");
        assert!(!error.to_string().contains(&user_seed), "{error}");

        // An account seed is not a user identity.
        let error = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_seed,
            UserIdentity::Seed(&signing_seed),
            &NatsScope::empty(),
            Duration::from_secs(60),
        )
        .expect_err("an account seed must not be a user");
        assert!(error.to_string().contains("not a user nkey"), "{error}");
        assert!(!error.to_string().contains(&signing_seed), "{error}");

        // An account public key is not a user identity either.
        let error = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_seed,
            UserIdentity::Public(&account.public_key()),
            &NatsScope::empty(),
            Duration::from_secs(60),
        )
        .expect_err("an account public key must not be a user");
        assert!(error.to_string().contains("not a user nkey"), "{error}");
        Ok(())
    }

    #[test]
    fn a_user_mint_debug_redacts_the_seed_and_the_jwt() -> SharedResult<()> {
        let account = KeyPair::new_account();
        let signing_key = KeyPair::new_account();
        let credentials = mint_user(
            Uuid::now_v7(),
            &account.public_key(),
            &signing_key.seed()?,
            UserIdentity::Fresh,
            &NatsScope::empty(),
            Duration::from_secs(60),
        )?;
        let debug = format!("{credentials:?}");
        assert!(debug.contains(&credentials.user_public_key), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let seed = credentials
            .user_seed
            .as_deref()
            .expect("the provisioning seed");
        assert!(!debug.contains(seed), "{debug}");
        assert!(!debug.contains(&credentials.user_jwt), "{debug}");
        Ok(())
    }

    #[test]
    fn the_legacy_credentials_debug_redacts_every_secret() -> SharedResult<()> {
        let credentials = mint(
            Uuid::now_v7(),
            &NatsScope::empty().publishing("iam.v0.audit.>"),
            Duration::from_secs(60),
        )?;
        let debug = format!("{credentials:?}");
        assert!(debug.contains(&credentials.account_public_key), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains(&credentials.account_seed), "{debug}");
        assert!(!debug.contains(&credentials.account_jwt), "{debug}");
        assert!(!debug.contains(&credentials.credentials_file), "{debug}");
        Ok(())
    }

    #[test]
    fn a_renewal_proof_roundtrips_and_rejects_wrong_possession() -> SharedResult<()> {
        let user = KeyPair::new_user();
        let seed = user.seed()?;
        let deployment_id = Uuid::now_v7();
        let timestamp = Utc::now().timestamp();

        let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
        verify_renewal_proof(&user.public_key(), deployment_id, timestamp, &signature)?;

        // Another seed's signature never verifies.
        let other = KeyPair::new_user().seed()?;
        let wrong = sign_renewal_proof(&other, deployment_id, timestamp)?;
        assert!(
            verify_renewal_proof(&user.public_key(), deployment_id, timestamp, &wrong).is_err()
        );

        // Another deployment or timestamp never verifies: the proof is bound.
        assert!(
            verify_renewal_proof(&user.public_key(), Uuid::now_v7(), timestamp, &signature)
                .is_err()
        );
        assert!(
            verify_renewal_proof(&user.public_key(), deployment_id, timestamp + 1, &signature)
                .is_err()
        );

        // Garbage never panics and never echoes the proof.
        let error = verify_renewal_proof(&user.public_key(), deployment_id, timestamp, "!!")
            .expect_err("garbage base64url");
        assert!(!error.to_string().contains(&signature), "{error}");
        assert!(sign_renewal_proof("not-a-seed", deployment_id, timestamp).is_err());
        Ok(())
    }
}
