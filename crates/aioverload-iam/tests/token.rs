//! Token and API key roundtrips, expiry, tampering and wrong-key rejection —
//! the credential layer of the IAM core library, exercised through its public
//! API only.

use std::collections::BTreeSet;
use std::time::Duration;

use aioverload_iam::apikey;
use aioverload_iam::principal::{Actor, PrincipalKind};
use aioverload_iam::token::{IssuedToken, TokenAuthority, TokenRequest, TokenVerifier};
use chrono::{SecondsFormat, Utc};
use pasetors::claims::Claims;
use pasetors::keys::AsymmetricSecretKey;
use pasetors::public;
use pasetors::version4::V4;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A scope list, as the token layer carries it.
fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

#[test]
fn tokens_roundtrip_the_whole_identity() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let subject = Uuid::now_v7();
    let issued = authority.issue(TokenRequest {
        subject,
        kind: PrincipalKind::Machine,
        scopes: &scopes(&["events.audit", "events.sandbox"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(120),
    })?;
    assert!(issued.token.starts_with("v4.public."));

    let claims = authority.verify(&issued.token)?;
    assert_eq!(claims.subject, subject);
    assert_eq!(claims.kind, PrincipalKind::Machine);
    assert_eq!(claims.scopes, scopes(&["events.audit", "events.sandbox"]));
    assert_eq!(claims.token_id, issued.token_id);
    assert_eq!(claims.expires_at, issued.expires_at);
    assert!(claims.on_behalf_of.is_none());
    // short-lived: minutes, not hours
    let lifetime = claims.expires_at - claims.issued_at;
    assert!(
        lifetime <= chrono::Duration::minutes(3),
        "tokens stay short"
    );
    Ok(())
}

#[test]
fn tokens_die_with_the_configured_ttl() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Human,
        scopes: &scopes(&[]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(1),
    })?;
    assert!(
        issued.expires_at <= Utc::now() + chrono::Duration::seconds(2),
        "the issued expiry matches the requested ttl"
    );
    Ok(())
}

#[test]
fn expired_tokens_are_rejected() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let (secret, public_key) = authority.to_config();
    let verifier = TokenAuthority::from_config(&secret, &public_key)?;

    // Craft a token whose exp is in the past, the way the library writes it,
    // signing with the configured seed directly.
    let mut claims = Claims::new()?;
    claims.subject(&Uuid::now_v7().to_string())?;
    claims.token_identifier(&Uuid::now_v7().to_string())?;
    claims.add_additional("kind", "human")?;
    claims.add_additional("scopes", Vec::<String>::new())?;
    let past =
        (Utc::now() - chrono::Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
    claims.expiration(&past)?;
    claims.issued_at(
        &(Utc::now() - chrono::Duration::minutes(6)).to_rfc3339_opts(SecondsFormat::Secs, true),
    )?;
    let token = sign_with_config_seed(&secret, &claims)?;

    let error = verifier
        .verify(&token)
        .expect_err("an expired token must not verify");
    assert!(
        error.to_string().contains("failed verification"),
        "expiry surfaces as a verification failure: {error}"
    );
    Ok(())
}

/// Signs hand-written claims with a configured seed, the credential-crafting
/// path of the tests.
fn sign_with_config_seed(secret_b64: &str, claims: &Claims) -> TestResult<String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    let secret = BASE64.decode(secret_b64.trim())?;
    let key = AsymmetricSecretKey::<V4>::from(&secret)?;
    Ok(public::sign(&key, claims, None, None)?)
}

#[test]
fn tampered_tokens_are_rejected() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Human,
        scopes: &scopes(&["events.run"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;

    // Flip one character of the payload.
    let mut bytes = issued.token.clone().into_bytes();
    let midpoint = bytes.len() / 2;
    bytes[midpoint] = if bytes[midpoint] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).expect("base64 stays valid UTF-8");
    assert!(authority.verify(&tampered).is_err());

    // Truncated and garbage tokens reject too.
    let truncated = issued.token[..issued.token.len() / 2].to_string();
    assert!(authority.verify(&truncated).is_err());
    assert!(authority.verify("").is_err());
    assert!(authority.verify("v4.public.not-a-token").is_err());
    Ok(())
}

#[test]
fn a_foreign_authority_rejects_the_token() -> TestResult<()> {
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
    let error = other
        .verify(&issued.token)
        .expect_err("another authority must reject the token");
    assert!(
        error.to_string().contains("failed verification"),
        "wrong key surfaces as a verification failure: {error}"
    );
    Ok(())
}

#[test]
fn the_config_roundtrip_restores_the_same_authority() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let (secret, public_key) = authority.to_config();
    let restored = TokenAuthority::from_config(&secret, &public_key)?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Human,
        scopes: &scopes(&["events.session"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    let claims = restored.verify(&issued.token)?;
    assert_eq!(claims.scopes, scopes(&["events.session"]));
    Ok(())
}

#[test]
fn delegated_tokens_carry_the_on_behalf_of_chain() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let delegator_id = Uuid::now_v7();
    let delegation_id = Uuid::now_v7();
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Agent,
        scopes: &scopes(&["events.sandbox"]),
        on_behalf_of: Some(Actor {
            id: delegator_id,
            kind: PrincipalKind::Human,
            delegation_id: Some(delegation_id),
        }),
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(600),
    })?;
    let claims = authority.verify(&issued.token)?;
    let actor = claims.on_behalf_of.expect("the act chain rides the token");
    assert_eq!(actor.id, delegator_id);
    assert_eq!(actor.kind, PrincipalKind::Human);
    assert_eq!(actor.delegation_id, Some(delegation_id));
    assert_eq!(claims.kind, PrincipalKind::Agent);
    Ok(())
}

#[test]
fn api_keys_generate_hash_and_verify() -> TestResult<()> {
    let hasher = apikey::KeyHasher::new();
    let generated = apikey::generate()?;
    let (id, secret) = apikey::parse(&generated.plaintext)?;
    assert_eq!(id, generated.id);

    let stored = hasher.hash(secret)?;
    assert!(stored.starts_with("$argon2id$"));
    assert!(hasher.verify(secret, &stored)?);
    assert!(!hasher.verify("wrong", &stored)?);

    // The plaintext embeds its id, so the row is found without scanning.
    assert!(generated.plaintext.starts_with("aio_"));
    let second = apikey::generate()?;
    assert_ne!(generated.plaintext, second.plaintext);
    assert!(apikey::parse("garbage").is_err());
    Ok(())
}

#[test]
fn hashes_verify_across_instances_and_reject_malformed_stores() -> TestResult<()> {
    let stored = apikey::KeyHasher::new().hash("machine-secret")?;
    let other = apikey::KeyHasher::new();
    assert!(other.verify("machine-secret", &stored)?);
    assert!(!other.verify("machine-secret-2", &stored)?);
    assert!(apikey::KeyHasher::new().verify("x", "not-a-phc").is_err());
    Ok(())
}

#[test]
fn proper_subsets_pass_the_delegation_gate() -> TestResult<()> {
    let held: BTreeSet<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
    let subset: BTreeSet<String> = ["a", "c"].iter().map(|s| s.to_string()).collect();
    aioverload_iam::principal::validate_delegation_scopes(&held, &subset)?;
    assert!(
        aioverload_iam::principal::validate_delegation_scopes(&held, &held).is_err(),
        "equal sets are not strictly smaller"
    );
    Ok(())
}

/// The library never leaks key material in its debug output.
#[test]
fn debug_output_masks_the_keypair() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let rendered = format!("{authority:?}");
    let (secret, _) = authority.to_config();
    assert!(
        !rendered.contains(&secret),
        "the debug output must not leak the secret seed"
    );
    let issued: IssuedToken = authority.issue(TokenRequest {
        subject: Uuid::nil(),
        kind: PrincipalKind::Human,
        scopes: &[],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(1),
    })?;
    assert!(!format!("{issued:?}").contains("secret"));
    Ok(())
}

#[test]
fn the_public_key_verifier_matches_the_authority() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Human,
        scopes: &scopes(&["events.run"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;

    // The consumer's construction: the published public key alone, no secret
    // anywhere in sight.
    let verifier = TokenVerifier::from_public_key(&authority.public_key_b64())?;
    let by_verifier = verifier.verify(&issued.token)?;
    let by_authority = authority.verify(&issued.token)?;
    assert_eq!(
        by_verifier, by_authority,
        "issuer and consumer verify identically"
    );

    // The tampered token fails on both, the same way.
    let mut bytes = issued.token.clone().into_bytes();
    let midpoint = bytes.len() / 2;
    bytes[midpoint] = if bytes[midpoint] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).expect("base64 stays valid UTF-8");
    assert!(verifier.verify(&tampered).is_err());
    assert!(authority.verify(&tampered).is_err());
    Ok(())
}

#[test]
fn the_authoritys_own_half_is_the_same_verifier() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Machine,
        scopes: &scopes(&["events.agent"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    let verifier = TokenVerifier::from_public_key(&authority.verifier().public_key_b64())?;
    assert_eq!(
        verifier.verify(&issued.token)?,
        authority.verify(&issued.token)?
    );
    Ok(())
}

#[test]
fn a_verifier_with_a_wrong_public_key_rejects_tokens() -> TestResult<()> {
    let issuer = TokenAuthority::generate()?;
    let issued = issuer.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Machine,
        scopes: &scopes(&["events.agent"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    let foreign = TokenAuthority::generate()?;
    let verifier = TokenVerifier::from_public_key(&foreign.public_key_b64())?;
    let error = verifier
        .verify(&issued.token)
        .expect_err("a wrong public key must reject the token");
    assert!(
        error.to_string().contains("failed verification"),
        "wrong key surfaces as a verification failure: {error}"
    );
    Ok(())
}

#[test]
fn the_verifier_rejects_expired_tokens() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let (secret, public_key) = authority.to_config();

    // Craft a token whose exp is in the past, the way the library writes it.
    let mut claims = Claims::new()?;
    claims.subject(&Uuid::now_v7().to_string())?;
    claims.token_identifier(&Uuid::now_v7().to_string())?;
    claims.add_additional("kind", "human")?;
    claims.add_additional("scopes", Vec::<String>::new())?;
    let past =
        (Utc::now() - chrono::Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
    claims.expiration(&past)?;
    claims.issued_at(
        &(Utc::now() - chrono::Duration::minutes(6)).to_rfc3339_opts(SecondsFormat::Secs, true),
    )?;
    let token = sign_with_config_seed(&secret, &claims)?;

    let verifier = TokenVerifier::from_public_key(&public_key)?;
    let error = verifier
        .verify(&token)
        .expect_err("an expired token must not verify");
    assert!(
        error.to_string().contains("failed verification"),
        "expiry surfaces as a verification failure: {error}"
    );
    Ok(())
}

#[test]
fn the_verifier_rejects_malformed_input_and_keys() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let verifier = TokenVerifier::from_public_key(&authority.public_key_b64())?;
    assert!(
        verifier.verify("").is_err(),
        "the empty string is not a token"
    );
    assert!(
        verifier.verify("v4.public.not-a-token").is_err(),
        "garbage is not a token"
    );
    // Malformed key material fails at construction, not at first use.
    assert!(TokenVerifier::from_public_key("not base64!").is_err());
    assert!(TokenVerifier::from_bytes(&[1, 2, 3]).is_err());
    Ok(())
}

/// A realistic lowercase hex sha256, as command proofs carry it.
const PAYLOAD_HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// Decodes the JSON claims payload of a `v4.public.` token: the body is the
/// base64url of the payload bytes followed by the 64-byte signature.
fn decode_payload(token: &str) -> TestResult<serde_json::Value> {
    use base64::Engine;
    let body = token
        .strip_prefix("v4.public.")
        .expect("a v4 public token")
        .split('.')
        .next()
        .expect("the payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body)?;
    let (payload, _signature) = bytes.split_at(bytes.len() - 64);
    Ok(serde_json::from_slice(payload)?)
}

#[test]
fn command_proof_claims_roundtrip() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let subject = Uuid::now_v7();
    let issued = authority.issue(TokenRequest {
        subject,
        kind: PrincipalKind::Machine,
        scopes: &scopes(&["events.sandbox"]),
        on_behalf_of: None,
        audience: Some("sandbox.v0.env.0192abcd-0000-7000-8000-000000000000.cmd.exec"),
        payload_hash: Some(PAYLOAD_HASH),
        ttl: Duration::from_secs(60),
    })?;
    assert!(issued.token.starts_with("v4.public."));

    let claims = authority.verify(&issued.token)?;
    assert_eq!(claims.subject, subject);
    assert_eq!(
        claims.audience.as_deref(),
        Some("sandbox.v0.env.0192abcd-0000-7000-8000-000000000000.cmd.exec"),
        "the proof is bound to its exact subject"
    );
    assert_eq!(
        claims.payload_hash.as_deref(),
        Some(PAYLOAD_HASH),
        "the proof is bound to its exact payload hash"
    );
    assert_eq!(claims.token_id, issued.token_id);
    assert_eq!(claims.expires_at, issued.expires_at);
    let lifetime = claims.expires_at - claims.issued_at;
    assert!(
        lifetime <= chrono::Duration::seconds(60),
        "a proof lives at most sixty seconds: {lifetime}"
    );
    Ok(())
}

#[test]
fn ordinary_tokens_carry_no_proof_claims() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Human,
        scopes: &scopes(&["events.run"]),
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;

    // The parsed claims report the binding absent...
    let claims = authority.verify(&issued.token)?;
    assert_eq!(claims.audience, None);
    assert_eq!(claims.payload_hash, None);

    // ...and the signed payload really carries no such keys: the additive
    // claims never leak into ordinary tokens, so existing tokens are
    // byte-for-byte what this crate has always issued.
    let payload = decode_payload(&issued.token)?;
    assert!(payload.get("aud").is_none(), "no aud claim: {payload}");
    assert!(
        payload.get("payload_hash").is_none(),
        "no payload_hash claim: {payload}"
    );
    Ok(())
}

#[test]
fn proofs_carry_the_delegation_chain() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let delegator_id = Uuid::now_v7();
    let delegation_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let issued = authority.issue(TokenRequest {
        subject: agent_id,
        kind: PrincipalKind::Agent,
        scopes: &scopes(&["events.sandbox"]),
        on_behalf_of: Some(Actor {
            id: delegator_id,
            kind: PrincipalKind::Human,
            delegation_id: Some(delegation_id),
        }),
        audience: Some("harness.v0.session.0192abcd-0000-7000-8000-000000000000.cmd.message"),
        payload_hash: Some(PAYLOAD_HASH),
        ttl: Duration::from_secs(45),
    })?;
    let claims = authority.verify(&issued.token)?;
    assert_eq!(claims.subject, agent_id);
    assert_eq!(claims.kind, PrincipalKind::Agent);
    assert_eq!(claims.scopes, scopes(&["events.sandbox"]));
    let actor = claims.on_behalf_of.expect("the act chain rides the proof");
    assert_eq!(actor.id, delegator_id);
    assert_eq!(actor.delegation_id, Some(delegation_id));
    assert_eq!(
        claims.audience.as_deref(),
        Some("harness.v0.session.0192abcd-0000-7000-8000-000000000000.cmd.message")
    );
    assert_eq!(claims.payload_hash.as_deref(), Some(PAYLOAD_HASH));
    Ok(())
}

#[tokio::test]
async fn command_proofs_expire_within_their_ttl() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let issued = authority.issue(TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Machine,
        scopes: &[],
        on_behalf_of: None,
        audience: Some("sandbox.v0.env.0192abcd-0000-7000-8000-000000000000.cmd.exec"),
        payload_hash: Some(PAYLOAD_HASH),
        ttl: Duration::from_secs(1),
    })?;
    assert!(
        authority.verify(&issued.token).is_ok(),
        "a fresh proof verifies"
    );

    tokio::time::sleep(Duration::from_millis(2100)).await;
    let error = authority
        .verify(&issued.token)
        .expect_err("an expired proof must not verify");
    assert!(
        error.to_string().contains("failed verification"),
        "expiry surfaces as a verification failure: {error}"
    );
    Ok(())
}

#[test]
fn proof_jtis_are_unique() -> TestResult<()> {
    let authority = TokenAuthority::generate()?;
    let mint = || {
        authority.issue(TokenRequest {
            subject: Uuid::now_v7(),
            kind: PrincipalKind::Machine,
            scopes: &[],
            on_behalf_of: None,
            audience: Some("sandbox.v0.env.0192abcd-0000-7000-8000-000000000000.cmd.exec"),
            payload_hash: Some(PAYLOAD_HASH),
            ttl: Duration::from_secs(60),
        })
    };
    let first = mint()?;
    let second = mint()?;
    assert_ne!(
        first.token_id, second.token_id,
        "every proof carries a fresh jti for the consumer's replay cache"
    );
    Ok(())
}
