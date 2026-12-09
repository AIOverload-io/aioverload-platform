//! Short-lived PASETO v4 public tokens (Ed25519) carrying platform identity.
//!
//! Tokens are the only credential that crosses an HTTP boundary after
//! authentication. [`TokenAuthority`] issues and verifies them with the
//! `pasetors` crate: v4.public, Ed25519, a JSON claims payload, expiry
//! validated at verification time against the clock (minutes, not hours —
//! the default lives in the server's layered config).
//!
//! The claims are the identity, the authority and the delegation chain:
//!
//! | Claim | Meaning |
//! |---|---|
//! | `sub` | the principal id the token speaks for |
//! | `kind` | the principal kind: `human`, `machine` or `agent` |
//! | `scopes` | the scopes the token grants (a delegated subset for agents) |
//! | `act` | the on-behalf-of actor: `{delegator_id, delegation_id}`, present for agents |
//! | `aud` | the exact audience the token is bound to — the command subject of a command proof; absent on ordinary tokens |
//! | `payload_hash` | the lowercase hex sha256 of the exact payload bytes the token is bound to; absent on ordinary tokens |
//! | `jti` | unique token id, for the audit trail |
//! | `iat` / `exp` | issued-at and expiry (RFC 3339) |
//!
//! `aud` and `payload_hash` are the command-proof binding of ADR-0016: a
//! proof is an ordinary platform token — same authority, same identity, same
//! delegation chain — additionally bound to one exact NATS command subject
//! and one exact payload. They are additive and optional: tokens issued
//! without them are byte-for-byte the tokens this crate has always issued.
//!
//! A verification failure is always a single error — wrong key, tampered
//! payload, expired — and the caller treats every failure the same way: deny.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, SecondsFormat, SubsecRound, Utc};
use pasetors::Public;
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricKeyPair, AsymmetricPublicKey, AsymmetricSecretKey, Generate};
use pasetors::public;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SharedResult;
use crate::principal::{Actor, PrincipalKind};

/// The claims of a platform token, parsed back from a verified PASETO payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaims {
    /// The principal the token speaks for.
    pub subject: Uuid,
    /// The principal kind.
    pub kind: PrincipalKind,
    /// The scopes the token grants.
    pub scopes: Vec<String>,
    /// The on-behalf-of actor, present for agent tokens.
    pub on_behalf_of: Option<Actor>,
    /// The exact audience the token is bound to (the `aud` claim) — the
    /// exact command subject of a command proof; `None` on ordinary tokens.
    pub audience: Option<String>,
    /// The lowercase hex sha256 of the exact payload bytes the token is
    /// bound to (the `payload_hash` claim); `None` on ordinary tokens.
    pub payload_hash: Option<String>,
    /// Unique token id (the `jti` claim).
    pub token_id: Uuid,
    /// When the token was issued.
    pub issued_at: DateTime<Utc>,
    /// When the token expires.
    pub expires_at: DateTime<Utc>,
}

/// A token issuance request.
#[derive(Debug, Clone)]
pub struct TokenRequest<'a> {
    /// The principal the token speaks for.
    pub subject: Uuid,
    /// The principal kind.
    pub kind: PrincipalKind,
    /// The scopes the token grants.
    pub scopes: &'a [String],
    /// The on-behalf-of actor, set when minting a delegated agent token.
    pub on_behalf_of: Option<Actor>,
    /// The exact audience to bind the token to (the `aud` claim) — the exact
    /// command subject of a command proof. `None` issues an ordinary token.
    pub audience: Option<&'a str>,
    /// The lowercase hex sha256 of the exact payload bytes to bind the token
    /// to (the `payload_hash` claim). `None` issues an ordinary token.
    pub payload_hash: Option<&'a str>,
    /// How long the token lives; tokens are short-lived by design.
    pub ttl: Duration,
}

/// The result of an issuance: the opaque token plus what it encodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// The opaque `v4.public.` token string.
    pub token: String,
    /// Unique token id, also carried as the `jti` claim.
    pub token_id: Uuid,
    /// When the token expires.
    pub expires_at: DateTime<Utc>,
}

/// Issues and verifies platform tokens: one Ed25519 keypair, no state.
#[derive(Clone, Debug)]
pub struct TokenAuthority {
    keypair: AsymmetricKeyPair<V4>,
    verifier: TokenVerifier,
}

impl TokenAuthority {
    /// Generates a fresh random authority. Ephemeral by nature: tokens die
    /// with the process, which is the dev/test default.
    ///
    /// # Errors
    ///
    /// Returns an error when the underlying key generation fails (OS entropy
    /// exhausted).
    pub fn generate() -> SharedResult<Self> {
        let keypair = AsymmetricKeyPair::<V4>::generate()
            .map_err(|e| format!("failed to generate the token signing keypair: {e}"))?;
        Ok(TokenAuthority {
            verifier: TokenVerifier::from_key(&keypair.public),
            keypair,
        })
    }

    /// Restores an authority from its configured keys: the base64 (standard
    /// alphabet) 64-byte Ed25519 secret key — the expanded form pasetors
    /// expects, seed ‖ public key, exactly what [`Self::to_config`] emits —
    /// and the base64 32-byte public key.
    ///
    /// The pair is proven consistent at construction by signing and verifying
    /// a probe token, so a mismatched configuration fails at boot, not at the
    /// first login.
    ///
    /// # Errors
    ///
    /// Returns an error when either key fails to decode, has the wrong length,
    /// or the pair does not match.
    pub fn from_config(secret_b64: &str, public_b64: &str) -> SharedResult<Self> {
        let secret = BASE64
            .decode(secret_b64.trim())
            .map_err(|e| format!("the configured token secret key is not valid base64: {e}"))?;
        let public_bytes = BASE64
            .decode(public_b64.trim())
            .map_err(|e| format!("the configured token public key is not valid base64: {e}"))?;
        let secret = AsymmetricSecretKey::<V4>::from(&secret)
            .map_err(|e| format!("the configured token secret key is not a valid v4 seed: {e}"))?;
        let public_key = AsymmetricPublicKey::<V4>::from(&public_bytes)
            .map_err(|e| format!("the configured token public key is not a valid v4 key: {e}"))?;
        let authority = TokenAuthority {
            verifier: TokenVerifier::from_key(&public_key),
            keypair: AsymmetricKeyPair {
                secret,
                public: public_key,
            },
        };
        // Prove the pair matches before serving a single request.
        let probe = authority.issue(TokenRequest {
            subject: Uuid::nil(),
            kind: PrincipalKind::Machine,
            scopes: &[],
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(1),
        })?;
        authority.verify(&probe.token)?;
        Ok(authority)
    }

    /// The authority's keys as config values: (base64 secret seed, base64
    /// public key). Round-trips through [`TokenAuthority::from_config`].
    #[must_use]
    pub fn to_config(&self) -> (String, String) {
        (
            BASE64.encode(self.keypair.secret.as_bytes()),
            BASE64.encode(self.keypair.public.as_bytes()),
        )
    }

    /// The base64 public key, for observability and key rotation ceremony.
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.keypair.public.as_bytes())
    }

    /// Issues a short-lived token for a request.
    ///
    /// # Errors
    ///
    /// Returns an error when the claims cannot be serialized or the signing
    /// fails; both mean the issuance cannot happen, never a partial token.
    pub fn issue(&self, request: TokenRequest<'_>) -> SharedResult<IssuedToken> {
        let now = Utc::now();
        // The PASETO library carries timestamps at second granularity; the
        // issuance result uses the same granularity so it round-trips exactly.
        let expires_at = (now
            + chrono::Duration::from_std(request.ttl)
                .map_err(|e| format!("the requested token ttl is out of range: {e}"))?)
        .trunc_subsecs(0);
        let token_id = Uuid::now_v7();

        let mut claims =
            Claims::new().map_err(|e| format!("failed to build the token claims: {e}"))?;
        // The PASETO library writes timestamps at second granularity; we set
        // ours explicitly so `expires_at` round-trips exactly.
        claims
            .expiration(&expires_at.to_rfc3339_opts(SecondsFormat::Secs, true))
            .map_err(|e| format!("failed to set the token expiration claim: {e}"))?;
        claims
            .subject(&request.subject.to_string())
            .map_err(|e| format!("failed to set the token subject: {e}"))?;
        claims
            .token_identifier(&token_id.to_string())
            .map_err(|e| format!("failed to set the token id: {e}"))?;
        claims
            .add_additional("kind", request.kind.to_string())
            .map_err(|e| format!("failed to set the token kind claim: {e}"))?;
        claims
            .add_additional("scopes", request.scopes)
            .map_err(|e| format!("failed to set the token scopes claim: {e}"))?;
        if let Some(actor) = &request.on_behalf_of {
            claims
                .add_additional(
                    "act",
                    serde_json::json!({
                        "delegator_id": actor.id,
                        "delegator_kind": actor.kind.to_string(),
                        "delegation_id": actor.delegation_id,
                    }),
                )
                .map_err(|e| format!("failed to set the token act claim: {e}"))?;
        }
        // The command-proof binding (ADR-0016): additive claims, written only
        // when the issuance asks for them, so ordinary tokens stay ordinary.
        if let Some(audience) = request.audience {
            claims
                .audience(audience)
                .map_err(|e| format!("failed to set the token audience claim: {e}"))?;
        }
        if let Some(payload_hash) = request.payload_hash {
            claims
                .add_additional("payload_hash", payload_hash)
                .map_err(|e| format!("failed to set the token payload hash claim: {e}"))?;
        }
        claims
            .issued_at(&issued_at_at(now))
            .map_err(|e| format!("failed to set the token issued-at claim: {e}"))?;

        let token = public::sign(&self.keypair.secret, &claims, None, None)
            .map_err(|e| format!("failed to sign the token: {e}"))?;
        Ok(IssuedToken {
            token,
            token_id,
            expires_at,
        })
    }

    /// The public-key-only verifier behind this authority — the half any
    /// consumer service verifies tokens with; never requires the secret.
    #[must_use]
    pub fn verifier(&self) -> &TokenVerifier {
        &self.verifier
    }

    /// Verifies a token and parses its claims.
    ///
    /// Expiry is validated against the wall clock by the PASETO library, so an
    /// expired token is simply a failed verification. Delegates to the
    /// [`TokenVerifier`] — the public half — so issuer and consumer verify
    /// identically by construction.
    ///
    /// # Errors
    ///
    /// Returns a single opaque error for every failure — malformed token,
    /// wrong signing key, tampered payload, expired — because callers treat
    /// them identically: deny.
    pub fn verify(&self, token: &str) -> SharedResult<TokenClaims> {
        self.verifier.verify(token)
    }
}

/// The public half of the token authority: verifies PASETO v4 public tokens
/// with the public key alone — never requires the secret.
///
/// Consumer services (sandbox, harness, bridge) verify bearer tokens — and
/// the delegation chains they carry — with this type, constructed from the
/// platform's published public key ([`TokenAuthority::public_key_b64`] or
/// the `token.signing_public_key` configuration). The issuer side stays
/// with [`TokenAuthority`].
#[derive(Clone, Debug)]
pub struct TokenVerifier {
    public: AsymmetricPublicKey<V4>,
}

impl TokenVerifier {
    /// Builds a verifier from an existing key — the authority's constructor
    /// path, keeping issuer and consumer verification identical.
    fn from_key(public: &AsymmetricPublicKey<V4>) -> Self {
        TokenVerifier {
            public: public.clone(),
        }
    }

    /// Restores a verifier from the base64 (standard alphabet) 32-byte
    /// public key alone.
    ///
    /// # Errors
    ///
    /// Returns an error when the key fails to decode or has the wrong
    /// length.
    pub fn from_public_key(public_b64: &str) -> SharedResult<Self> {
        let public_bytes = BASE64
            .decode(public_b64.trim())
            .map_err(|e| format!("the configured token public key is not valid base64: {e}"))?;
        TokenVerifier::from_bytes(&public_bytes)
    }

    /// Restores a verifier from the raw 32-byte public key.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes are not a valid v4 public key.
    pub fn from_bytes(public: &[u8]) -> SharedResult<Self> {
        let public_key = AsymmetricPublicKey::<V4>::from(public)
            .map_err(|e| format!("the token public key is not a valid v4 key: {e}"))?;
        Ok(TokenVerifier { public: public_key })
    }

    /// The base64 public key this verifier verifies with — for service
    /// configuration and key-rotation ceremonies.
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.public.as_bytes())
    }

    /// Verifies a token and parses its claims — the same verification the
    /// issuer's [`TokenAuthority::verify`] performs, by construction.
    ///
    /// Expiry is validated against the wall clock by the PASETO library, so
    /// an expired token is simply a failed verification.
    ///
    /// # Errors
    ///
    /// Returns a single opaque error for every failure — malformed token,
    /// wrong signing key, tampered payload, expired — because callers treat
    /// them identically: deny.
    pub fn verify(&self, token: &str) -> SharedResult<TokenClaims> {
        let untrusted = UntrustedToken::<Public, V4>::try_from(token)
            .map_err(|_| "the bearer token is not a valid PASETO v4 public token".to_string())?;
        let rules = ClaimsValidationRules::new();
        let trusted =
            public::verify(&self.public, &untrusted, &rules, None, None).map_err(|_| {
                "the bearer token failed verification (wrong key, tampered or expired)".to_string()
            })?;
        let claims = trusted
            .payload_claims()
            .ok_or_else(|| "the verified token carries no claims".to_string())?;
        parse_claims(claims)
    }
}

/// Parses the verified PASETO claims into the platform's [`TokenClaims`].
fn parse_claims(claims: &Claims) -> SharedResult<TokenClaims> {
    let subject = string_claim(claims, "sub")?
        .parse()
        .map_err(|_| "the token subject is not a uuid".to_string())?;
    let kind: PrincipalKind = string_claim(claims, "kind")?
        .parse()
        .map_err(|e| format!("the token kind claim is invalid: {e}"))?;
    let token_id = string_claim(claims, "jti")?
        .parse()
        .map_err(|_| "the token id claim is not a uuid".to_string())?;
    let scopes = claims
        .get_claim("scopes")
        .and_then(|value| value.as_array())
        .map(|array| {
            array
                .iter()
                .filter_map(|scope| scope.as_str().map(|scope| scope.to_string()))
                .collect()
        })
        .ok_or_else(|| "the token misses its scopes claim".to_string())?;
    let issued_at = parse_time(&string_claim(claims, "iat")?)?;
    let expires_at = parse_time(&string_claim(claims, "exp")?)?;
    // The proof binding claims are optional: absent on ordinary tokens.
    let audience = claims
        .get_claim("aud")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());
    let payload_hash = claims
        .get_claim("payload_hash")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());
    let on_behalf_of = match claims.get_claim("act") {
        None => None,
        Some(value) => {
            let delegator_id: Uuid = value
                .get("delegator_id")
                .and_then(|id| id.as_str())
                .ok_or_else(|| "the token act claim misses delegator_id".to_string())?
                .parse()
                .map_err(|_| "the token act delegator_id is not a uuid".to_string())?;
            let delegator_kind: PrincipalKind = value
                .get("delegator_kind")
                .and_then(|kind| kind.as_str())
                .ok_or_else(|| "the token act claim misses delegator_kind".to_string())?
                .parse()
                .map_err(|e| format!("the token act delegator_kind is invalid: {e}"))?;
            let delegation_id = match value.get("delegation_id").and_then(|id| id.as_str()) {
                Some(id) => Some(
                    id.parse()
                        .map_err(|_| "the token act delegation_id is not a uuid".to_string())?,
                ),
                None => None,
            };
            Some(Actor {
                id: delegator_id,
                kind: delegator_kind,
                delegation_id,
            })
        }
    };
    Ok(TokenClaims {
        subject,
        kind,
        scopes,
        on_behalf_of,
        audience,
        payload_hash,
        token_id,
        issued_at,
        expires_at,
    })
}

/// Reads a string claim, failing with a named error when absent or not a string.
fn string_claim(claims: &Claims, name: &str) -> SharedResult<String> {
    claims
        .get_claim(name)
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .ok_or_else(|| format!("the token misses its `{name}` claim").into())
}

/// Parses an RFC 3339 claim timestamp.
fn parse_time(raw: &str) -> SharedResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| format!("the token timestamp `{raw}` is not RFC 3339").into())
}

/// The `iat` claim value for a timestamp.
fn issued_at_at(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn scopes(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn issue_verify_roundtrip_preserves_every_claim() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let actor = Actor {
            id: Uuid::now_v7(),
            kind: PrincipalKind::Human,
            delegation_id: Some(Uuid::now_v7()),
        };
        let issued = authority.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Agent,
            scopes: &scopes(&["events.sandbox"]),
            on_behalf_of: Some(actor.clone()),
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(60),
        })?;
        assert!(issued.token.starts_with("v4.public."));

        let claims = authority.verify(&issued.token)?;
        assert_eq!(claims.token_id, issued.token_id);
        assert_eq!(claims.expires_at, issued.expires_at);
        assert_eq!(claims.kind, PrincipalKind::Agent);
        assert_eq!(claims.scopes, scopes(&["events.sandbox"]));
        let act = claims.on_behalf_of.expect("the act chain must survive");
        assert_eq!(act.id, actor.id);
        assert_eq!(act.delegation_id, actor.delegation_id);
        assert!(claims.issued_at <= Utc::now());
        Ok(())
    }

    #[test]
    fn config_roundtrip_restores_the_same_authority() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let (secret, public_key) = authority.to_config();
        let restored = TokenAuthority::from_config(&secret, &public_key)?;
        let issued = authority.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Human,
            scopes: &scopes(&["events.run"]),
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(60),
        })?;
        let claims = restored.verify(&issued.token)?;
        assert_eq!(claims.scopes, scopes(&["events.run"]));
        Ok(())
    }

    #[test]
    fn mismatched_config_pair_is_rejected_at_construction() -> SharedResult<()> {
        let first = TokenAuthority::generate()?;
        let second = TokenAuthority::generate()?;
        let (secret, _) = first.to_config();
        let (_, wrong_public) = second.to_config();
        let error = TokenAuthority::from_config(&secret, &wrong_public)
            .expect_err("a mismatched pair must fail the probe");
        assert!(
            error.to_string().contains("verification"),
            "the probe failure should surface: {error}"
        );
        Ok(())
    }

    #[test]
    fn another_authority_rejects_the_token() -> SharedResult<()> {
        let issuer = TokenAuthority::generate()?;
        let other = TokenAuthority::generate()?;
        let issued = issuer.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Machine,
            scopes: &scopes(&["events.agent"]),
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(60),
        })?;
        assert!(
            other.verify(&issued.token).is_err(),
            "a token signed by another key must not verify"
        );
        Ok(())
    }

    #[test]
    fn tampered_tokens_are_rejected() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let issued = authority.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Human,
            scopes: &scopes(&["events.session"]),
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(60),
        })?;
        let mut bytes = issued.token.clone().into_bytes();
        let midpoint = bytes.len() / 2;
        // Flipping one payload byte breaks the signature: the auth tag covers
        // the payload and the Ed25519 signature covers both.
        bytes[midpoint] = if bytes[midpoint] == b'A' { b'B' } else { b'A' };
        let tampered =
            String::from_utf8(bytes).expect("flipping one base64 character stays valid UTF-8");

        assert!(authority.verify(&tampered).is_err());
        assert!(authority.verify("").is_err());
        assert!(authority.verify("v4.public.garbage").is_err());
        assert!(authority.verify("v3.public.garbage").is_err());
        Ok(())
    }

    #[test]
    fn delegated_token_carries_a_strictly_smaller_scope_subset() -> SharedResult<()> {
        let authority = TokenAuthority::generate()?;
        let delegator_scopes: BTreeSet<String> = ["events.a", "events.b", "events.c"]
            .iter()
            .map(|scope| scope.to_string())
            .collect();
        let delegated = ["events.a", "events.c"]
            .iter()
            .map(|scope| scope.to_string())
            .collect::<BTreeSet<_>>();
        crate::principal::validate_delegation_scopes(&delegator_scopes, &delegated)?;

        let issued = authority.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Agent,
            scopes: &delegated.into_iter().collect::<Vec<_>>(),
            on_behalf_of: Some(Actor {
                id: Uuid::now_v7(),
                kind: PrincipalKind::Human,
                delegation_id: Some(Uuid::now_v7()),
            }),
            audience: None,
            payload_hash: None,
            ttl: Duration::from_secs(60),
        })?;
        let claims = authority.verify(&issued.token)?;
        assert_eq!(claims.kind, PrincipalKind::Agent);
        assert!(claims.scopes.len() < delegator_scopes.len());
        Ok(())
    }
}
