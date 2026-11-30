//! Machine API keys: generation, argon2id-hashed storage, constant-time verify.
//!
//! Machines authenticate with API keys. The plaintext key exists exactly once —
//! in the response of [`crate`] minting it — and only an argon2id hash (a PHC
//! string) is stored. The plaintext embeds its own row id
//! (`aio_<uuid>_<secret>`) so verification finds the stored hash by id and then
//! proves the secret against it in constant time (the argon2 comparison runs
//! over fixed-length digests, and password-hash's verification is
//! constant-time by construction).
//!
//! Verification never distinguishes failure reasons: unknown id, revoked key
//! and wrong secret are all one answer — deny.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use rand::RngCore;
use uuid::Uuid;

use aioverload_shared::tracing;

use crate::SharedResult;

/// Prefix of every API key, so tooling can recognize them at a glance.
pub const KEY_PREFIX: &str = "aio_";

/// How many random bytes back a key's secret.
const SECRET_BYTES: usize = 32;

/// A freshly generated API key: the plaintext shown once, and the row id it
/// embeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedApiKey {
    /// The id of the key row; also embedded in the plaintext.
    pub id: Uuid,
    /// The full plaintext, shown exactly once: `aio_<uuid>_<base64url>`.
    pub plaintext: String,
}

/// Generates a new API key.
///
/// # Errors
///
/// Returns an error only when the OS entropy source fails.
pub fn generate() -> SharedResult<GeneratedApiKey> {
    let id = Uuid::now_v7();
    let mut secret = [0u8; SECRET_BYTES];
    rand::rng().fill_bytes(&mut secret);
    let plaintext = format!("{KEY_PREFIX}{id}_{}", BASE64URL.encode(secret));
    Ok(GeneratedApiKey { id, plaintext })
}

/// Splits a plaintext API key into its row id and its secret.
///
/// # Errors
///
/// Returns an error when the key is not of the `aio_<uuid>_<secret>` shape.
pub fn parse(plaintext: &str) -> SharedResult<(Uuid, &str)> {
    let stripped = plaintext
        .strip_prefix(KEY_PREFIX)
        .ok_or_else(|| "the api key is malformed: expected aio_<uuid>_<secret>".to_string())?;
    let (id, secret) = stripped
        .split_once('_')
        .ok_or_else(|| "the api key is malformed: expected aio_<uuid>_<secret>".to_string())?;
    let id = id
        .parse()
        .map_err(|_| "the api key id is not a uuid".to_string())?;
    if secret.is_empty() {
        return Err("the api key is malformed: empty secret".into());
    }
    Ok((id, secret))
}

/// Hashes and verifies API keys and passwords with argon2id.
///
/// One instance carries the cost parameters; cheap to clone-per-use or to hold
/// in shared state.
#[derive(Clone)]
pub struct KeyHasher {
    argon2: Argon2<'static>,
    /// The lazily pre-computed timing-equalizer hash: unknown ids verify
    /// against it so response times do not enumerate accounts. Computed at
    /// most once per hasher, over a fixed salt — it is not a secret, only a
    /// cost target.
    timing_equalizer: std::sync::OnceLock<String>,
}

/// The fixed salt of the timing-equalizer hash. Salt reuse is taboo for real
/// credentials; this hash stores none — it exists to burn one argon2id
/// verification for probes against unknown ids.
const EQUALIZER_SALT: &[u8] = b"aioverload-iam-timing-equalizer-salt";

/// The secret hashed into the timing equalizer. It is not a credential, is
/// never stored anywhere, and its verification result is always discarded.
const EQUALIZER_SECRET: &str = "aioverload-iam timing equalizer: never a credential";

impl KeyHasher {
    /// Argon2id, version 0x13, with the crate's default cost parameters
    /// (m=19456 KiB, t=2, p=1) — the OWASP-recommended profile.
    #[must_use]
    pub fn new() -> Self {
        KeyHasher {
            argon2: Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default()),
            timing_equalizer: std::sync::OnceLock::new(),
        }
    }

    /// Hashes a secret into a PHC string for storage.
    ///
    /// # Errors
    ///
    /// Returns an error when hashing fails (cryptographic backend error);
    /// never returns a partial hash.
    pub fn hash(&self, secret: &str) -> SharedResult<String> {
        let salt = SaltString::generate(&mut OsRng);
        let hash = self
            .argon2
            .hash_password(secret.as_bytes(), &salt)
            .map_err(|e| format!("failed to hash the secret with argon2id: {e}"))?;
        Ok(hash.to_string())
    }

    /// Verifies a secret against a stored PHC string.
    ///
    /// The comparison inside argon2 runs over fixed-length digests in constant
    /// time; a malformed stored hash is an error, a wrong secret is `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored PHC string cannot be parsed.
    pub fn verify(&self, secret: &str, stored: &str) -> SharedResult<bool> {
        let parsed = PasswordHash::new(stored)
            .map_err(|e| format!("the stored argon2id hash is malformed: {e}"))?;
        self.argon2
            .verify_password(secret.as_bytes(), &parsed)
            .map(|_| true)
            .or_else(|error| match error {
                argon2::password_hash::Error::Password => Ok(false),
                other => Err(format!("argon2id verification failed: {other}").into()),
            })
    }

    /// Burns one argon2id verification of the attempted secret against a
    /// pre-computed dummy hash — the timing equalizer.
    ///
    /// Unknown usernames and unknown api-key ids must cost the same argon2id
    /// work as known ones, or the response time enumerates which accounts
    /// exist. The equalizer hash is computed lazily (at most once per
    /// hasher, over a fixed salt) and the result is always discarded.
    ///
    /// # Errors
    ///
    /// Returns an error when the verification machinery fails; a wrong
    /// attempted secret is still `Ok(false)`.
    pub fn verify_dummy(&self, attempted: &str) -> SharedResult<bool> {
        let stored = self.timing_equalizer.get_or_init(|| {
            match SaltString::encode_b64(EQUALIZER_SALT)
                .map_err(|e| e.to_string())
                .and_then(|salt| {
                    self.argon2
                        .hash_password(EQUALIZER_SECRET.as_bytes(), &salt)
                        .map_err(|e| format!("failed to compute the timing equalizer: {e}"))
                        .map(|hash| hash.to_string())
                }) {
                Ok(hash) => hash,
                Err(error) => {
                    tracing::error!(
                        error = %error,
                        "the timing equalizer could not be computed; probes against unknown ids no longer burn verification cost"
                    );
                    String::new()
                }
            }
        });
        if stored.is_empty() {
            // A broken crypto backend: the deny still stands, only the cost
            // equalization degrades (and the error was logged above).
            return Ok(false);
        }
        self.verify(attempted, stored)
    }
}

impl Default for KeyHasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_have_the_documented_shape() -> SharedResult<()> {
        let first = generate()?;
        let second = generate()?;
        assert!(first.plaintext.starts_with(KEY_PREFIX));
        assert_ne!(first.plaintext, second.plaintext, "keys are unique");
        let (id, secret) = parse(&first.plaintext)?;
        assert_eq!(id, first.id);
        assert!(!secret.is_empty());
        Ok(())
    }

    #[test]
    fn malformed_keys_are_rejected_with_clear_errors() {
        for malformed in ["", "aio", "aio_", "aio_not-a-uuid_secret", "aio_123_secret"] {
            assert!(parse(malformed).is_err(), "`{malformed}` must not parse");
        }
    }

    #[test]
    fn hash_verify_roundtrip() -> SharedResult<()> {
        let hasher = KeyHasher::new();
        let stored = hasher.hash("the-secret")?;
        assert!(
            stored.starts_with("$argon2id$"),
            "storage is an argon2id PHC string: {stored}"
        );
        assert!(hasher.verify("the-secret", &stored)?);
        assert!(!hasher.verify("wrong-secret", &stored)?);
        Ok(())
    }

    #[test]
    fn hashes_are_salted_and_verifiable_across_instances() -> SharedResult<()> {
        let hasher = KeyHasher::new();
        let first = hasher.hash("same-secret")?;
        let second = hasher.hash("same-secret")?;
        assert_ne!(first, second, "each hash carries a fresh salt");
        assert!(KeyHasher::new().verify("same-secret", &first)?);
        assert!(KeyHasher::new().verify("same-secret", &second)?);
        Ok(())
    }

    #[test]
    fn malformed_stored_hash_is_an_error_not_a_silent_deny() -> SharedResult<()> {
        let hasher = KeyHasher::new();
        let error = hasher
            .verify("secret", "not-a-phc-string")
            .expect_err("a malformed stored hash must surface");
        assert!(
            error.to_string().contains("malformed"),
            "error should say the stored hash is broken: {error}"
        );
        Ok(())
    }

    #[test]
    fn the_timing_equalizer_burns_a_verification_and_never_matches() -> SharedResult<()> {
        let hasher = KeyHasher::new();
        // The first call computes the equalizer hash, the later ones reuse it;
        // every probe burns the cost and every result is a deny: the
        // equalizer is a cost target, never a credential.
        assert!(!hasher.verify_dummy("attacker-probe")?);
        assert!(!hasher.verify_dummy("attacker-probe")?);
        assert!(!hasher.verify_dummy("a-third-probe")?);
        // The equalizer secret itself would verify against the dummy hash —
        // proving one argon2id pass runs — but no caller ever gets there:
        // the result is always discarded. What must hold is the cost, and
        // that the call succeeds on the second (cached) use.
        Ok(())
    }
}
