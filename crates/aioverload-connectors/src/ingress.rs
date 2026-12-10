//! The public webhook boundary's neutral half (ADR-0022 §4): the
//! HMAC-SHA256 verification over the **raw request body** — constant-time,
//! before anything else — the 1 MiB body cap, and the response vocabulary.
//! The vendor module owns the header names and the payload filtering; this
//! module owns the cryptography and the status mapping.
//!
//! There is no signed timestamp: replay protection is the delivery id plus
//! the deterministic ids (see [`crate::ids`]), per the vendor's own
//! redelivery semantics.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The raw body cap (ADR-0022 §4): 1 MiB, over → 413.
pub const BODY_LIMIT: usize = 1024 * 1024;

/// Verifies a `sha256=<hex>` HMAC-SHA256 signature over the raw body,
/// constant-time. The vendor's official test vector is a committed unit
/// test of the vendor module.
#[must_use]
pub fn verify_hmac_sha256(secret: &str, body: &[u8], signature_header: &str) -> bool {
    let Some(hex) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(expected) = decode_hex(hex) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

/// Computes the `sha256=<hex>` HMAC-SHA256 of a body — the signing half,
/// used by the simulated vendor of the acceptance suite.
#[must_use]
pub fn sign_hmac_sha256(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("the HMAC key accepts any length");
    mac.update(body);
    format!("sha256={:x}", mac.finalize().into_bytes())
}

/// Lowercase-hex decodes a signature; `None` on any malformed pair.
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect()
}

/// The ingress response vocabulary (ADR-0022 §4, ADR-0036 §4): the 2XX goes
/// out within the vendor's ack window; a publish failure is a 502 so the
/// vendor marks the delivery failed (GitHub does **not** automatically
/// redeliver after a 502/timeout — re-delivery is manual or a new family
/// event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressStatus {
    /// A vendor ping — 200.
    Ping,
    /// A terminally ledgered redelivery — 200.
    AlreadyHandled,
    /// Filtered out — 202.
    Ignored,
    /// Durably accepted (the import family's PublishAck arrived) — 202.
    Accepted,
    /// The durable publish failed — 502.
    PublishFailed,
    /// Missing or invalid signature — 401.
    Unauthorized,
    /// Malformed payload after a valid signature — 400.
    Malformed,
    /// The raw body exceeds the cap — 413.
    TooLarge,
}

impl IngressStatus {
    /// The HTTP status code of the vocabulary entry.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            IngressStatus::Ping | IngressStatus::AlreadyHandled => 200,
            IngressStatus::Ignored | IngressStatus::Accepted => 202,
            IngressStatus::PublishFailed => 502,
            IngressStatus::Unauthorized => 401,
            IngressStatus::Malformed => 400,
            IngressStatus::TooLarge => 413,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GitHub's official test vector (docs: validating webhook deliveries):
    /// secret `It's a Secret to Everybody`, payload `Hello, World!`.
    #[test]
    fn the_official_vector_verifies() {
        let signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(verify_hmac_sha256(
            "It's a Secret to Everybody",
            b"Hello, World!",
            signature
        ));
        assert!(!verify_hmac_sha256("wrong", b"Hello, World!", signature));
        assert!(!verify_hmac_sha256(
            "It's a Secret to Everybody",
            b"Hello, World?",
            signature
        ));
        assert!(!verify_hmac_sha256(
            "It's a Secret to Everybody",
            b"Hello, World!",
            "sha256=zz"
        ));
        assert!(!verify_hmac_sha256(
            "It's a Secret to Everybody",
            b"Hello, World!",
            ""
        ));
        // the signing half round-trips
        assert_eq!(
            sign_hmac_sha256("It's a Secret to Everybody", b"Hello, World!"),
            signature
        );
    }

    #[test]
    fn the_status_vocabulary_maps() {
        assert_eq!(IngressStatus::Ping.code(), 200);
        assert_eq!(IngressStatus::AlreadyHandled.code(), 200);
        assert_eq!(IngressStatus::Ignored.code(), 202);
        assert_eq!(IngressStatus::Accepted.code(), 202);
        assert_eq!(IngressStatus::PublishFailed.code(), 502);
        assert_eq!(IngressStatus::Unauthorized.code(), 401);
        assert_eq!(IngressStatus::Malformed.code(), 400);
        assert_eq!(IngressStatus::TooLarge.code(), 413);
    }
}
