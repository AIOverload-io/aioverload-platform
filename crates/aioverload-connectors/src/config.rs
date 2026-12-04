//! The neutral configuration helper (ADR-0022 §9): a secret value whose
//! `Debug` never prints it. Vendor configurations wrap their secrets
//! (private keys, webhook secrets, service tokens) in [`Secret`] so a
//! derived or manual `Debug` over the config can never leak them; secrets
//! arrive only via the vendor's env/file configuration, never committed,
//! never logged, never in the database, JetStream or agents.

/// A secret string with a redacted `Debug`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl Secret {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// Reads the secret value — the only accessor; never logged.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("(redacted)")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("(redacted)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debug_and_display_never_print_the_secret() {
        let secret = Secret::new("super-secret-value");
        assert_eq!(format!("{secret:?}"), "(redacted)");
        assert_eq!(format!("{secret}"), "(redacted)");
        assert_eq!(secret.expose(), "super-secret-value");
        // serde is transparent: the value round-trips for config loading
        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(json, "\"super-secret-value\"");
        let back: Secret = serde_json::from_str(&json).unwrap();
        assert_eq!(back.expose(), "super-secret-value");
    }
}
