//! Operator-mode custody (ADR-0021 §5): the account-JWT build and rebuild,
//! the least-privilege SYS push, and the bootstrap material generation.
//!
//! One platform account holds every deployment user; the account JWT carries
//! no `exp` — it is rebuilt from public metadata (the signing key, the
//! revocation list) and pushed to `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE`. IAM
//! holds the operator seed (redacted, config-mounted) solely to sign those
//! rebuilds; the account signing key signs the deployment user JWTs; the SYS
//! account seed mints short-lived, least-privilege push users on demand — no
//! stored bearer anywhere. No seed or JWT ever appears in `Debug`, logs or
//! error messages.

use std::collections::BTreeMap;
use std::time::Duration;

use aioverload_events::bus::{AuthCredential, BusOptions, EventBus};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use chrono::Utc;
use nkeys::KeyPair;
use serde_json::json;
use uuid::Uuid;

use crate::SharedResult;
use crate::nats_creds::{NatsScope, NatsUserCredentials, UserIdentity, mint_user};

/// How long a minted SYS push user lives: one push needs seconds; five
/// minutes bounds a stuck one.
const SYS_USER_TTL: Duration = Duration::from_secs(300);

/// The IAM-side custody of the operator-mode secrets (ADR-0021 §5). Every
/// seed is validated at construction and redacted from
/// [`Debug`](std::fmt::Debug); the seeds are never exposed again.
pub struct OperatorCustody {
    account_public_key: String,
    account_signing_seed: String,
    operator_seed: String,
    sys_account_seed: String,
    signing_public_key: String,
    sys_account_public_key: String,
}

impl std::fmt::Debug for OperatorCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorCustody")
            .field("account_public_key", &self.account_public_key)
            .field("account_signing_seed", &"<redacted>")
            .field("operator_seed", &"<redacted>")
            .field("sys_account_seed", &"<redacted>")
            .field("signing_public_key", &self.signing_public_key)
            .field("sys_account_public_key", &self.sys_account_public_key)
            .finish()
    }
}

/// Parses an nkey seed and requires its public key to carry `prefix`.
fn checked_seed(seed: &str, prefix: char, what: &str) -> SharedResult<String> {
    let pair = KeyPair::from_seed(seed)
        .map_err(|e| format!("the {what} is not a valid nkey seed: {e}"))?;
    let public_key = pair.public_key();
    if !public_key.starts_with(prefix) {
        return Err(format!("the {what} is not a {prefix}-prefixed nkey").into());
    }
    Ok(public_key)
}

impl OperatorCustody {
    /// Validates the configured material: the account public key, the account
    /// signing seed, the operator seed and the SYS account seed must all be
    /// the expected nkey types. Fails the boot, never a request.
    ///
    /// # Errors
    ///
    /// Returns an error naming the invalid field — never echoing a seed.
    pub fn new(
        account_public_key: &str,
        account_signing_seed: &str,
        operator_seed: &str,
        sys_account_seed: &str,
    ) -> SharedResult<Self> {
        let account = KeyPair::from_public_key(account_public_key)
            .map_err(|e| format!("the account public key is not a valid nkey: {e}"))?;
        if !account.public_key().starts_with('A') {
            return Err("the account public key is not an account nkey".into());
        }
        let signing_public_key = checked_seed(account_signing_seed, 'A', "account signing seed")?;
        checked_seed(operator_seed, 'O', "operator seed")?;
        let sys_account_public_key = checked_seed(sys_account_seed, 'A', "SYS account seed")?;
        Ok(OperatorCustody {
            account_public_key: account_public_key.to_string(),
            account_signing_seed: account_signing_seed.to_string(),
            operator_seed: operator_seed.to_string(),
            sys_account_seed: sys_account_seed.to_string(),
            signing_public_key,
            sys_account_public_key,
        })
    }

    /// The platform account's public key.
    #[must_use]
    pub fn account_public_key(&self) -> &str {
        &self.account_public_key
    }

    /// The account signing key's public key (registered in the account JWT's
    /// `signing_keys`).
    #[must_use]
    pub fn signing_public_key(&self) -> &str {
        &self.signing_public_key
    }

    /// The SYS account's public key.
    #[must_use]
    pub fn sys_account_public_key(&self) -> &str {
        &self.sys_account_public_key
    }

    /// Mints one deployment user JWT (provision: fresh identity; renew: the
    /// binding's stable public key) with the deployment's exact subjects.
    ///
    /// # Errors
    ///
    /// Returns an error when the mint fails; no partial credential.
    pub fn mint_deployment_user(
        &self,
        principal_id: Uuid,
        user: UserIdentity<'_>,
        scope: &NatsScope,
        ttl: Duration,
    ) -> SharedResult<NatsUserCredentials> {
        mint_user(
            principal_id,
            &self.account_public_key,
            &self.account_signing_seed,
            user,
            scope,
            ttl,
        )
    }

    /// Rebuilds the platform account JWT from public metadata: the signing
    /// key and the revocation list (`user_public_key` → revocation unix
    /// timestamp). No `exp` — the account JWT is rebuilt on change, never
    /// left to lapse — the explicit unlimited limits nsc renders (an absent
    /// limits object decodes `conn: 0`, "no active connections"), and
    /// JetStream enabled with unlimited storage: the platform streams live
    /// on this account, and a rebuild without the JetStream limits would
    /// disable it and remove them.
    ///
    /// # Errors
    ///
    /// Returns an error when the operator seed cannot sign.
    pub fn build_account_jwt(&self, revocations: &BTreeMap<String, i64>) -> SharedResult<String> {
        build_account_jwt(
            &self.account_public_key,
            &self.operator_seed,
            std::slice::from_ref(&self.signing_public_key),
            revocations,
            AccountJetStream::Enabled,
        )
    }

    /// Mints the least-privilege SYS user one push connects with: publish on
    /// exactly the account's `CLAIMS.UPDATE` subject, subscribe its own
    /// inbox — nothing else.
    ///
    /// # Errors
    ///
    /// Returns an error when the mint fails.
    pub fn mint_sys_user(&self) -> SharedResult<NatsUserCredentials> {
        let scope = NatsScope::empty()
            .publishing(format!(
                "$SYS.REQ.ACCOUNT.{}.CLAIMS.UPDATE",
                self.account_public_key
            ))
            .subscribing("_INBOX.>");
        mint_user(
            Uuid::nil(),
            &self.sys_account_public_key,
            &self.sys_account_seed,
            UserIdentity::Fresh,
            &scope,
            SYS_USER_TTL,
        )
    }
}

/// Signs a JWT with an nkey seed.
fn sign_jwt(claims: serde_json::Value, signer: &KeyPair) -> SharedResult<String> {
    let header = json!({ "typ": "JWT", "alg": "ed25519-nkey" });
    let segment = |value: &serde_json::Value| BASE64URL.encode(value.to_string().as_bytes());
    let signing_input = format!("{}.{}", segment(&header), segment(&claims));
    let signature = signer
        .sign(signing_input.as_bytes())
        .map_err(|e| format!("failed to sign the JWT: {e}"))?;
    Ok(format!("{signing_input}.{}", BASE64URL.encode(signature)))
}

/// Whether an account JWT enables JetStream for its account.
///
/// The platform account MUST enable it — the platform streams (BRIDGE_CMD,
/// BRIDGE_EVT, …) live on it, and an account JWT without JetStream limits
/// disables JetStream for the account, so a rebuild pushed without them
/// fails stream creation (`JetStream not enabled for account`, 10039) and
/// removes existing streams. The SYS account MUST NOT: the server refuses
/// JetStream on the system account and fatals at boot when it is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountJetStream {
    /// JetStream enabled with unlimited storage (`mem_storage: -1`,
    /// `disk_storage: -1`) — the platform account.
    Enabled,
    /// No JetStream limits — disabled for the account; the SYS account.
    Disabled,
}

/// Builds an account JWT signed by the operator: no `exp` (rebuilt on
/// change), the explicit unlimited limits, the account's signing keys and —
/// only when non-empty — the revocation list. `jetstream` decides whether
/// the account may use JetStream: enabled for the platform account,
/// disabled for SYS (see [`AccountJetStream`]).
///
/// # Errors
///
/// Returns an error when the operator seed is invalid or cannot sign.
pub fn build_account_jwt(
    account_public_key: &str,
    operator_seed: &str,
    signing_keys: &[String],
    revocations: &BTreeMap<String, i64>,
    jetstream: AccountJetStream,
) -> SharedResult<String> {
    let operator = KeyPair::from_seed(operator_seed)
        .map_err(|e| format!("the operator seed is not a valid nkey seed: {e}"))?;
    let mut limits = json!({
        "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1,
        "wildcards": true, "conn": -1, "leaf": -1,
    });
    if jetstream == AccountJetStream::Enabled {
        limits["mem_storage"] = json!(-1);
        limits["disk_storage"] = json!(-1);
    }
    let mut nats_claims = json!({
        "type": "account",
        "version": 2,
        "limits": limits,
    });
    if !signing_keys.is_empty() {
        nats_claims["signing_keys"] = json!(signing_keys);
    }
    if !revocations.is_empty() {
        nats_claims["revocations"] = json!(revocations);
    }
    sign_jwt(
        json!({
            "sub": account_public_key,
            "iss": operator.public_key(),
            "iat": Utc::now().timestamp(),
            "jti": Uuid::now_v7().to_string(),
            "nats": nats_claims,
        }),
        &operator,
    )
}

/// Pushes an account JWT to `$SYS.REQ.ACCOUNT.<id>.CLAIMS.UPDATE` with a
/// bounded retry, connecting as a fresh least-privilege SYS user per attempt.
///
/// Retries cover transport failures (the bus unreachable, a timed-out
/// request); a deterministic refusal — an authentication failure or a server
/// error reply — fails at once, because no retry fixes a broken custody. The
/// exhaustion error names the attempt budget; no error echoes the JWT or a
/// seed.
///
/// # Errors
///
/// Returns an error when every attempt failed or the server refused the
/// claims.
pub async fn push_account_jwt(
    nats_url: &str,
    custody: &OperatorCustody,
    account_jwt: &str,
    retries: u32,
    delay: Duration,
) -> SharedResult<()> {
    let subject = format!(
        "$SYS.REQ.ACCOUNT.{}.CLAIMS.UPDATE",
        custody.account_public_key()
    );
    let mut attempts_left = retries;
    loop {
        match push_attempt(nats_url, custody, &subject, account_jwt).await {
            Ok(()) => return Ok(()),
            Err(PushFailure::Refused(reason)) => {
                return Err(format!("the server refused the account claims push: {reason}").into());
            }
            Err(PushFailure::Transient(error)) => {
                if attempts_left == 0 {
                    return Err(format!(
                        "the account claims push failed after {} attempts: {error}",
                        retries + 1
                    )
                    .into());
                }
                attempts_left -= 1;
                futures_timer::Delay::new(delay).await;
            }
        }
    }
}

/// Why one push attempt failed.
enum PushFailure {
    /// Deterministic: an authentication failure or a server error reply.
    Refused(String),
    /// Transport-level: worth a bounded retry.
    Transient(String),
}

/// One connect + request + reply-check attempt.
async fn push_attempt(
    nats_url: &str,
    custody: &OperatorCustody,
    subject: &str,
    account_jwt: &str,
) -> Result<(), PushFailure> {
    let sys_user = custody
        .mint_sys_user()
        .map_err(|e| PushFailure::Refused(e.to_string()))?;
    let seed = sys_user
        .user_seed
        .clone()
        .ok_or_else(|| PushFailure::Refused("the SYS user mint returned no seed".to_string()))?;
    let credential = AuthCredential::new(sys_user.user_jwt.clone(), seed);
    let bus = EventBus::connect(
        BusOptions::new(nats_url)
            .with_name("iam-account-pusher")
            .with_auth_credential(credential),
    )
    .await
    .map_err(|e| {
        // An authentication/authorization refusal is deterministic — the same
        // classification the bus's own boot retry applies.
        if e.to_string().contains("authorization") || e.to_string().contains("authentication") {
            PushFailure::Refused(e.to_string())
        } else {
            PushFailure::Transient(e.to_string())
        }
    })?;
    let reply = bus
        .client()
        .request(subject.to_string(), account_jwt.to_string().into())
        .await
        .map_err(|e| PushFailure::Transient(format!("the claims request failed: {e}")))?;
    let body = String::from_utf8_lossy(&reply.payload);
    if body.contains("\"error\"") {
        return Err(PushFailure::Refused(format!(
            "the server answered with an error: {body}"
        )));
    }
    Ok(())
}

/// The freshly generated operator-mode material (the CLI bootstrap). The
/// seeds are the platform's root secrets: they are written to the custody
/// config and the one-time handover, never logged, redacted from
/// [`Debug`](std::fmt::Debug).
#[derive(Clone)]
pub struct BootstrapMaterial {
    /// The operator public key.
    pub operator_public_key: String,
    /// The operator seed — the root of trust; custody config + handover only.
    pub operator_seed: String,
    /// The self-signed operator JWT (public; rides the server config).
    pub operator_jwt: String,
    /// The platform account public key.
    pub account_public_key: String,
    /// The platform account seed — the account root; handover only, IAM
    /// never needs it at runtime.
    pub account_seed: String,
    /// The account signing key public key.
    pub signing_public_key: String,
    /// The account signing seed — signs every deployment user JWT.
    pub account_signing_seed: String,
    /// The SYS account public key.
    pub sys_account_public_key: String,
    /// The SYS account seed — mints the least-privilege push users.
    pub sys_account_seed: String,
    /// The SYS account JWT (public; seeds the resolver directory at boot).
    pub sys_account_jwt: String,
}

impl std::fmt::Debug for BootstrapMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapMaterial")
            .field("operator_public_key", &self.operator_public_key)
            .field("operator_seed", &"<redacted>")
            .field("operator_jwt", &self.operator_jwt)
            .field("account_public_key", &self.account_public_key)
            .field("account_seed", &"<redacted>")
            .field("signing_public_key", &self.signing_public_key)
            .field("account_signing_seed", &"<redacted>")
            .field("sys_account_public_key", &self.sys_account_public_key)
            .field("sys_account_seed", &"<redacted>")
            .field("sys_account_jwt", &self.sys_account_jwt)
            .finish()
    }
}

impl BootstrapMaterial {
    /// The runtime custody view of this material.
    ///
    /// # Errors
    ///
    /// Returns an error when the generated material fails validation (cannot
    /// happen for freshly generated keys).
    pub fn custody(&self) -> SharedResult<OperatorCustody> {
        OperatorCustody::new(
            &self.account_public_key,
            &self.account_signing_seed,
            &self.operator_seed,
            &self.sys_account_seed,
        )
    }

    /// Renders the nats-server configuration: operator mode, full resolver,
    /// JetStream (the platform streams need it). Public material only.
    #[must_use]
    pub fn render_server_config(&self, resolver_dir: &str) -> String {
        format!(
            "port: 4222\n\
             jetstream: enabled\n\
             operator: \"{operator_jwt}\"\n\
             system_account: \"{sys}\"\n\
             resolver: {{\n  type: full\n  dir: {resolver_dir}\n}}\n",
            operator_jwt = self.operator_jwt,
            sys = self.sys_account_public_key,
        )
    }

    /// Renders the `[operator]` block of the IAM server configuration — the
    /// custody mount. Secret: it carries the seeds, redacted here only in
    /// the sense that the file itself is the secret store.
    #[must_use]
    pub fn render_iam_config(&self, nats_url: &str) -> String {
        format!(
            "[operator]\n\
             url = \"{nats_url}\"\n\
             account_public_key = \"{account}\"\n\
             account_signing_seed = \"{signing}\"\n\
             operator_seed = \"{operator}\"\n\
             sys_account_seed = \"{sys}\"\n",
            account = self.account_public_key,
            signing = self.account_signing_seed,
            operator = self.operator_seed,
            sys = self.sys_account_seed,
        )
    }

    /// The one-time operator handover: the two root secrets, printed once by
    /// the bootstrap and never written anywhere else.
    #[must_use]
    pub fn render_handover(&self) -> String {
        format!(
            "==================== ONE-TIME OPERATOR HANDOVER ====================\n\
             These two seeds are the platform's root secrets. Store them in a\n\
             password manager or an offline safe NOW; they are shown exactly\n\
             once and are never logged or written to a file by this tool.\n\n\
             operator seed (signs account JWT rebuilds):\n  {operator}\n\n\
             account seed (the platform account root; not needed at runtime):\n  {account}\n\
             ===================================================================\n",
            operator = self.operator_seed,
            account = self.account_seed,
        )
    }
}

/// Generates the full operator-mode material: a fresh operator, the platform
/// account with one signing key, and the SYS account with its resolver-seed
/// JWT.
///
/// # Errors
///
/// Returns an error when a key or the operator JWT cannot be produced.
pub fn generate_bootstrap() -> SharedResult<BootstrapMaterial> {
    let operator = KeyPair::new_operator();
    let operator_seed = operator
        .seed()
        .map_err(|e| format!("failed to render the operator seed: {e}"))?;
    let operator_jwt = sign_jwt(
        json!({
            "sub": operator.public_key(),
            "iss": operator.public_key(),
            "iat": Utc::now().timestamp(),
            "jti": Uuid::now_v7().to_string(),
            "nats": { "type": "operator", "version": 2 },
        }),
        &operator,
    )?;

    let account = KeyPair::new_account();
    let signing = KeyPair::new_account();
    let sys_account = KeyPair::new_account();
    // The SYS seed JWT must NOT enable JetStream: the server refuses it on
    // the system account and fatals at boot when it is enabled.
    let sys_account_jwt = build_account_jwt(
        &sys_account.public_key(),
        &operator_seed,
        &[],
        &BTreeMap::new(),
        AccountJetStream::Disabled,
    )?;

    Ok(BootstrapMaterial {
        operator_public_key: operator.public_key(),
        operator_seed,
        operator_jwt,
        account_public_key: account.public_key(),
        account_seed: account
            .seed()
            .map_err(|e| format!("failed to render the account seed: {e}"))?,
        signing_public_key: signing.public_key(),
        account_signing_seed: signing
            .seed()
            .map_err(|e| format!("failed to render the signing seed: {e}"))?,
        sys_account_public_key: sys_account.public_key(),
        sys_account_seed: sys_account
            .seed()
            .map_err(|e| format!("failed to render the SYS account seed: {e}"))?,
        sys_account_jwt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nats_creds::decode_jwt_claims;

    #[test]
    fn generated_bootstrap_is_valid_and_renders() -> SharedResult<()> {
        let material = generate_bootstrap()?;
        assert!(material.operator_public_key.starts_with('O'));
        assert!(material.account_public_key.starts_with('A'));
        assert!(material.signing_public_key.starts_with('A'));
        assert!(material.sys_account_public_key.starts_with('A'));
        material.custody()?;

        let server = material.render_server_config("/data/resolver");
        assert!(server.contains(&format!("operator: \"{}\"", material.operator_jwt)));
        assert!(server.contains(&format!(
            "system_account: \"{}\"",
            material.sys_account_public_key
        )));
        assert!(server.contains("type: full"), "{server}");
        assert!(server.contains("jetstream: enabled"), "{server}");
        assert!(!server.contains(&material.operator_seed), "{server}");

        let iam = material.render_iam_config("nats://127.0.0.1:4222");
        assert!(iam.contains(&material.account_signing_seed), "{iam}");
        assert!(iam.contains("account_public_key"), "{iam}");

        let handover = material.render_handover();
        assert!(handover.contains(&material.operator_seed), "{handover}");
        assert!(handover.contains(&material.account_seed), "{handover}");

        let debug = format!("{material:?}");
        assert!(!debug.contains(&material.operator_seed), "{debug}");
        assert!(!debug.contains(&material.account_seed), "{debug}");
        assert!(!debug.contains(&material.account_signing_seed), "{debug}");
        assert!(!debug.contains(&material.sys_account_seed), "{debug}");
        Ok(())
    }

    #[test]
    fn the_account_jwt_has_no_exp_and_carries_the_revocations() -> SharedResult<()> {
        let material = generate_bootstrap()?;
        let custody = material.custody()?;
        let mut revocations = BTreeMap::new();
        revocations.insert("UDUMMYUSERKEY".to_string(), 1_700_000_000_i64);
        let jwt = custody.build_account_jwt(&revocations)?;
        let claims = decode_jwt_claims(&jwt)?;

        assert_eq!(claims["sub"], material.account_public_key.as_str());
        assert_eq!(claims["iss"], material.operator_public_key.as_str());
        assert_eq!(claims["nats"]["type"], "account");
        assert!(claims.get("exp").is_none(), "the account JWT never expires");
        assert_eq!(claims["nats"]["limits"]["conn"], json!(-1));
        // The platform account MUST carry the JetStream limits: without them
        // the account has JetStream disabled and a rebuild pushed on revoke
        // removes the platform streams (10039).
        assert_eq!(claims["nats"]["limits"]["mem_storage"], json!(-1));
        assert_eq!(claims["nats"]["limits"]["disk_storage"], json!(-1));
        assert_eq!(
            claims["nats"]["signing_keys"],
            json!([material.signing_public_key])
        );
        assert_eq!(
            claims["nats"]["revocations"]["UDUMMYUSERKEY"],
            json!(1_700_000_000)
        );

        // An empty revocation list omits the claim entirely.
        let jwt = custody.build_account_jwt(&BTreeMap::new())?;
        let claims = decode_jwt_claims(&jwt)?;
        assert!(claims["nats"].get("revocations").is_none());
        Ok(())
    }

    #[test]
    fn the_sys_seed_jwt_keeps_jetstream_disabled() -> SharedResult<()> {
        // nats-server refuses JetStream on the system account and fatals at
        // boot when the seeded SYS account JWT enables it.
        let material = generate_bootstrap()?;
        let claims = decode_jwt_claims(&material.sys_account_jwt)?;
        assert_eq!(claims["sub"], material.sys_account_public_key.as_str());
        let limits = claims["nats"]["limits"].as_object().expect("the limits");
        assert!(
            !limits.contains_key("mem_storage") && !limits.contains_key("disk_storage"),
            "the SYS seed JWT must carry no JetStream limits: {limits:?}"
        );
        Ok(())
    }

    #[test]
    fn the_sys_user_is_least_privilege() -> SharedResult<()> {
        let material = generate_bootstrap()?;
        let custody = material.custody()?;
        let sys_user = custody.mint_sys_user()?;
        let claims = decode_jwt_claims(&sys_user.user_jwt)?;
        assert_eq!(
            claims["nats"]["pub"]["allow"],
            json!([format!(
                "$SYS.REQ.ACCOUNT.{}.CLAIMS.UPDATE",
                material.account_public_key
            )])
        );
        assert_eq!(claims["nats"]["sub"]["allow"], json!(["_INBOX.>"]));
        assert_eq!(claims["iss"], material.sys_account_public_key.as_str());
        Ok(())
    }

    #[test]
    fn custody_validation_rejects_wrong_material_without_leaking() -> SharedResult<()> {
        let material = generate_bootstrap()?;
        // A user seed where the operator seed belongs.
        let user_seed = KeyPair::new_user().seed()?;
        let error = OperatorCustody::new(
            &material.account_public_key,
            &material.account_signing_seed,
            &user_seed,
            &material.sys_account_seed,
        )
        .expect_err("a user seed is not an operator seed");
        assert!(error.to_string().contains("operator seed"), "{error}");
        assert!(!error.to_string().contains(&user_seed), "{error}");

        let error = OperatorCustody::new(
            &material.sys_account_public_key,
            &material.account_signing_seed,
            &material.operator_seed,
            "garbage",
        )
        .expect_err("garbage is not a seed");
        assert!(error.to_string().contains("SYS account seed"), "{error}");
        Ok(())
    }

    #[test]
    fn the_custody_debug_is_redacted() -> SharedResult<()> {
        let material = generate_bootstrap()?;
        let custody = material.custody()?;
        let debug = format!("{custody:?}");
        assert!(debug.contains(&material.account_public_key), "{debug}");
        assert!(!debug.contains(&material.operator_seed), "{debug}");
        assert!(!debug.contains(&material.account_signing_seed), "{debug}");
        assert!(!debug.contains(&material.sys_account_seed), "{debug}");
        Ok(())
    }
}
