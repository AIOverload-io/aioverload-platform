//! The typed subject scheme of the platform, with a mandatory version segment.
//!
//! Every event travels on a subject of the form `<domain>.v<version>.<event>`, for
//! example `sandbox.v0.env.created`, `iam.v0.audit.allow` or `bridge.v0.session.create`.
//!
//! The version segment pins the payload contract carried on the subject: a breaking
//! change to an event must land as a *new* version segment (`v1` published next to
//! `v0`, serving both until consumers migrate), never as an edit of the existing
//! segment. The [`crate::schema`] module turns that rule into a CI gate.
//!
//! [`Subject`] values are validated on construction, so producers cannot publish on
//! malformed or unversioned subjects. [`SubjectFilter`] values give consumers the same
//! guarantees for subscriptions, with the usual NATS wildcards: `*` matches exactly one
//! token and `>` matches one or more trailing tokens (and must therefore be last).

use std::fmt;

use crate::SharedResult;

/// The version segment of a subject: the `v0` in `sandbox.v0.env.created`.
///
/// Version segments are ordered: a consumer that understands `v1` can decide to also
/// accept `v0` while migrating, but a producer must never change what a given segment
/// means on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(u32);

impl Version {
    /// The first, unstable version of every event (`v0`).
    pub const V0: Version = Version(0);

    /// The second version segment, used by the first breaking change of a graduated
    /// event (`v1`, published next to `v0`).
    pub const V1: Version = Version(1);

    /// Builds a version segment from its number (`Version::new(2)` is `v2`).
    #[must_use]
    pub const fn new(number: u32) -> Version {
        Version(number)
    }

    /// The version number (`0` for `v0`).
    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Validates one literal subject segment: non-empty, lowercase, `[a-z0-9_-]`.
fn validate_segment(raw: &str, segment: &str) -> SharedResult<()> {
    if segment.is_empty() {
        return Err(format!("invalid subject `{raw}`: empty segment").into());
    }
    if !segment
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(format!(
            "invalid subject `{raw}`: segment `{segment}` must use only lowercase [a-z0-9_-]"
        )
        .into());
    }
    Ok(())
}

/// Parses a version segment such as `v0` or `v17`.
fn parse_version_segment(raw: &str, segment: &str) -> SharedResult<Version> {
    let invalid = || {
        format!(
            "invalid subject `{raw}`: segment `{segment}` is not a version segment (expected `v0`, `v1`, ...)"
        )
    };
    let Some(number) = segment.strip_prefix('v') else {
        return Err(invalid().into());
    };
    let number: u32 = number.parse().map_err(|_| invalid())?;
    Ok(Version::new(number))
}

/// A validated publish subject: `<domain>.v<version>.<event>`.
///
/// Built through [`Subject::new`], [`Subject::parse`] or [`Subject::builder`]. The
/// version segment always sits between the domain and the event, e.g.
/// `sandbox.v0.env.created`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    domain: String,
    version: Version,
    event: String,
}

impl Subject {
    /// Builds a subject from its domain, version segment and event part.
    ///
    /// # Errors
    ///
    /// Returns an error if the domain or one of the event segments is empty or uses
    /// characters outside `[a-z0-9_-]`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use aioverload_events::subject::{Subject, Version};
    /// let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    /// assert_eq!(subject.to_string(), "sandbox.v0.env.created");
    /// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    /// ```
    pub fn new(
        domain: impl AsRef<str>,
        version: Version,
        event: impl AsRef<str>,
    ) -> SharedResult<Subject> {
        let domain = domain.as_ref();
        let event = event.as_ref();
        validate_segment(domain, domain)?;
        for segment in event.split('.') {
            validate_segment(&format!("{domain}.{version}.{event}"), segment)?;
        }
        Ok(Subject {
            domain: domain.to_owned(),
            version,
            event: event.to_owned(),
        })
    }

    /// Parses and validates a full subject string.
    ///
    /// # Errors
    ///
    /// Returns an error if the string is not a valid `<domain>.v<version>.<event>`
    /// subject: empty or invalid segments, a missing version segment, or a missing
    /// event part.
    ///
    /// # Examples
    ///
    /// ```
    /// # use aioverload_events::subject::{Subject, Version};
    /// let subject = Subject::parse("agent.v0.launched")?;
    /// assert_eq!(subject.domain(), "agent");
    /// assert_eq!(subject.version(), Version::V0);
    /// assert_eq!(subject.event(), "launched");
    /// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    /// ```
    pub fn parse(subject: impl AsRef<str>) -> SharedResult<Subject> {
        let raw = subject.as_ref();
        let mut segments = raw.split('.');
        let domain = segments.next().unwrap_or_default();
        let version_segment = segments.next().unwrap_or_default();
        let event_segments: Vec<&str> = segments.collect();

        validate_segment(raw, domain)?;
        if event_segments.is_empty() {
            return Err(format!(
                "invalid subject `{raw}`: missing event part, expected `<domain>.v<version>.<event>`"
            ).into());
        }
        let version = parse_version_segment(raw, version_segment)?;
        for segment in &event_segments {
            validate_segment(raw, segment)?;
        }
        Ok(Subject {
            domain: domain.to_owned(),
            version,
            event: event_segments.join("."),
        })
    }

    /// Starts building a subject with the typed builder.
    ///
    /// # Examples
    ///
    /// ```
    /// # use aioverload_events::subject::{Subject, SubjectBuilder, Version};
    /// let subject: Subject = Subject::builder()
    ///     .domain("sandbox")
    ///     .version(Version::V0)
    ///     .event("env.created")
    ///     .build()?;
    /// assert_eq!(subject.to_string(), "sandbox.v0.env.created");
    /// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    /// ```
    #[must_use]
    pub fn builder() -> SubjectBuilder {
        SubjectBuilder {
            domain: None,
            version: None,
            event: None,
        }
    }

    /// The domain segment, e.g. `sandbox`.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The version segment, e.g. `v0`.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The event part after the version segment, e.g. `env.created`.
    #[must_use]
    pub fn event(&self) -> &str {
        &self.event
    }

    /// The exact-match subscription filter for this subject.
    #[must_use]
    pub fn as_filter(&self) -> SubjectFilter {
        // The subject is already validated, so the filter cannot fail to build.
        SubjectFilter {
            raw: self.to_string(),
        }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.domain, self.version, self.event)
    }
}

/// Typed builder for [`Subject`]; see [`Subject::builder`].
#[derive(Debug, Default)]
pub struct SubjectBuilder {
    domain: Option<String>,
    version: Option<Version>,
    event: Option<String>,
}

impl SubjectBuilder {
    /// Sets the domain segment, e.g. `sandbox`.
    #[must_use]
    pub fn domain(mut self, domain: impl AsRef<str>) -> Self {
        self.domain = Some(domain.as_ref().to_owned());
        self
    }

    /// Sets the version segment, e.g. `Version::V0`.
    #[must_use]
    pub fn version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the event part, e.g. `env.created` (may contain dots).
    #[must_use]
    pub fn event(mut self, event: impl AsRef<str>) -> Self {
        self.event = Some(event.as_ref().to_owned());
        self
    }

    /// Validates and builds the subject.
    ///
    /// # Errors
    ///
    /// Returns an error if a segment is missing or does not satisfy the subject rules.
    pub fn build(self) -> SharedResult<Subject> {
        let Some(domain) = self.domain else {
            return Err("invalid subject: missing domain segment".into());
        };
        let Some(version) = self.version else {
            return Err(format!("invalid subject `{domain}.*`: missing version segment").into());
        };
        let Some(event) = self.event else {
            return Err(format!("invalid subject `{domain}.{version}`: missing event part").into());
        };
        Subject::new(&domain, version, &event)
    }
}

/// A validated subscription filter, e.g. `sandbox.v0.env.>`, `sandbox.v0.*.created` or
/// `sandbox.>` (to receive every version of a domain's events).
///
/// Unlike a [`Subject`], a filter may contain the NATS wildcards: `*` as a whole
/// segment matching exactly one segment, and `>` as the last segment matching one or
/// more trailing segments. Everything else follows the same lowercase rules as
/// [`Subject`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubjectFilter {
    raw: String,
}

impl SubjectFilter {
    /// Validates and builds a filter.
    ///
    /// # Errors
    ///
    /// Returns an error if the filter is empty, contains an empty segment, uses
    /// characters outside `[a-z0-9_-*]`, or places `>` anywhere but in last position.
    ///
    /// # Examples
    ///
    /// ```
    /// # use aioverload_events::subject::{Subject, SubjectFilter, Version};
    /// let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    /// let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    /// assert!(filter.matches(&subject));
    /// # Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    /// ```
    pub fn new(filter: impl AsRef<str>) -> SharedResult<SubjectFilter> {
        let raw = filter.as_ref();
        let segments: Vec<&str> = raw.split('.').collect();
        for (index, segment) in segments.iter().enumerate() {
            if *segment == ">" {
                if index != segments.len() - 1 {
                    return Err(format!(
                        "invalid subject filter `{raw}`: `>` must be the last segment"
                    )
                    .into());
                }
            } else if *segment == "*" {
                continue;
            } else {
                // Rejects empty and non-canonical segments, including the empty filter.
                validate_segment(raw, segment)?;
            }
        }
        Ok(SubjectFilter {
            raw: raw.to_owned(),
        })
    }

    /// The filter as it appears on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Whether the filter matches a subject, with NATS wildcard semantics: `*` matches
    /// exactly one segment, `>` matches one or more trailing segments.
    #[must_use]
    pub fn matches(&self, subject: &Subject) -> bool {
        let filter_segments: Vec<&str> = self.raw.split('.').collect();
        let subject_raw = subject.to_string();
        let subject_segments: Vec<&str> = subject_raw.split('.').collect();
        let mut position = 0;
        for segment in &filter_segments {
            if *segment == ">" {
                return position < subject_segments.len();
            }
            if position >= subject_segments.len() {
                return false;
            }
            if *segment != "*" && *segment != subject_segments[position] {
                return false;
            }
            position += 1;
        }
        position == subject_segments.len()
    }
}

impl fmt::Display for SubjectFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_builds_the_canonical_form() -> SharedResult<()> {
        let subject = Subject::builder()
            .domain("sandbox")
            .version(Version::V0)
            .event("env.created")
            .build()?;
        assert_eq!(subject.to_string(), "sandbox.v0.env.created");
        assert_eq!(subject.domain(), "sandbox");
        assert_eq!(subject.version(), Version::V0);
        assert_eq!(subject.event(), "env.created");
        Ok(())
    }

    #[test]
    fn builder_rejects_missing_segments() {
        assert!(Subject::builder().build().is_err());
        assert!(Subject::builder().domain("sandbox").build().is_err());
        assert!(Subject::builder().version(Version::V0).build().is_err());
        assert!(Subject::builder().event("env.created").build().is_err());
        assert!(
            Subject::builder()
                .domain("sandbox")
                .version(Version::V0)
                .build()
                .is_err()
        );
    }

    #[test]
    fn new_builds_multi_token_events() -> SharedResult<()> {
        let subject = Subject::new("iam", Version::V0, "audit.allow")?;
        assert_eq!(subject.to_string(), "iam.v0.audit.allow");
        Ok(())
    }

    #[test]
    fn parse_splits_domain_version_and_event() -> SharedResult<()> {
        for (raw, domain, version, event) in [
            ("sandbox.v0.env.created", "sandbox", 0, "env.created"),
            ("agent.v0.launched", "agent", 0, "launched"),
            ("session.v0.started", "session", 0, "started"),
            ("bridge.v0.session.create", "bridge", 0, "session.create"),
            ("sandbox.v1.env.created", "sandbox", 1, "env.created"),
        ] {
            let subject = Subject::parse(raw)?;
            assert_eq!(subject.domain(), domain);
            assert_eq!(subject.version(), Version::new(version));
            assert_eq!(subject.event(), event);
            assert_eq!(subject.to_string(), raw);
        }
        Ok(())
    }

    #[test]
    fn parse_rejects_malformed_subjects() {
        for raw in [
            "",
            ".",
            "sandbox",
            "sandbox.v0",
            "sandbox.env.created",     // missing version segment
            "sandbox.0.env.created",   // version segment without the `v`
            "sandbox.vX.env.created",  // non-numeric version
            "sandbox.v.env.created",   // empty version number
            "sandbox..env.created",    // empty segment
            ".sandbox.v0.env.created", // leading dot
            "sandbox.v0.env.created.", // trailing dot
            "sandbox.v0.env.created ", // whitespace
            "Sandbox.v0.env.created",  // uppercase domain
            "sandbox.v0.ENV.created",  // uppercase event
            "sandbox.v0.env.created*", // wildcard in a publish subject
            "sandbox.v0.env.>",        // wildcard in a publish subject
        ] {
            assert!(Subject::parse(raw).is_err(), "`{raw}` should not parse");
        }
    }

    #[test]
    fn new_rejects_wildcards_and_case() {
        assert!(Subject::new("sandbox", Version::V0, "env.created*").is_err());
        assert!(Subject::new("SANDBOX", Version::V0, "env.created").is_err());
        assert!(Subject::new("sandbox", Version::V0, "Env.Created").is_err());
        assert!(Subject::new("", Version::V0, "env.created").is_err());
        assert!(Subject::new("sandbox", Version::V0, "").is_err());
        assert!(Subject::new("sandbox", Version::V0, "env..created").is_err());
    }

    #[test]
    fn versions_display_and_order() {
        assert_eq!(Version::V0.to_string(), "v0");
        assert_eq!(Version::new(7).to_string(), "v7");
        assert!(Version::V0 < Version::V1);
        assert_eq!(Version::V1.number(), 1);
    }

    #[test]
    fn filters_accept_wildcards_in_valid_positions() -> SharedResult<()> {
        for raw in [
            "sandbox.v0.env.created",
            "sandbox.v0.env.>",
            "sandbox.v0.>",
            "sandbox.>",
            ">",
            "sandbox.v0.*.created",
            "sandbox.*.env.created",
            "*.*.*.created",
        ] {
            assert!(SubjectFilter::new(raw).is_ok(), "`{raw}` should be valid");
        }
        Ok(())
    }

    #[test]
    fn filters_reject_malformed_wildcards() {
        for raw in [
            "",
            "sandbox.>.env",
            "sandbox..env",
            "sandbox.v0.ENV",
            "sandbox.v0.env*",
        ] {
            assert!(
                SubjectFilter::new(raw).is_err(),
                "`{raw}` should be invalid"
            );
        }
    }

    #[test]
    fn filters_match_with_nats_semantics() -> SharedResult<()> {
        let created = Subject::new("sandbox", Version::V0, "env.created")?;
        let ready = Subject::new("sandbox", Version::V0, "env.ready")?;
        let launched = Subject::new("agent", Version::V0, "launched")?;
        let created_v1 = Subject::new("sandbox", Version::new(1), "env.created")?;

        let exact = SubjectFilter::new("sandbox.v0.env.created")?;
        let trailing = SubjectFilter::new("sandbox.v0.env.>")?;
        let domain = SubjectFilter::new("sandbox.>")?;
        let any_version = SubjectFilter::new("sandbox.*.env.created")?;
        let token = SubjectFilter::new("sandbox.v0.*.created")?;

        assert!(exact.matches(&created));
        assert!(!exact.matches(&ready));
        assert!(trailing.matches(&created));
        assert!(trailing.matches(&ready));
        assert!(!trailing.matches(&launched));
        assert!(domain.matches(&created));
        assert!(!domain.matches(&launched));
        assert!(any_version.matches(&created));
        assert!(any_version.matches(&created_v1));
        assert!(!any_version.matches(&launched));
        assert!(token.matches(&created));
        assert!(!token.matches(&ready));
        Ok(())
    }

    #[test]
    fn trailing_wildcard_needs_at_least_one_segment() -> SharedResult<()> {
        let filter = SubjectFilter::new("sandbox.v0.>")?;
        let subject = Subject::new("sandbox", Version::V0, "env.ready")?;
        assert!(filter.matches(&subject));
        // a filter with fewer segments than the subject does not match the subject tail
        assert!(!SubjectFilter::new("sandbox.v0.env")?.matches(&subject));
        Ok(())
    }

    #[test]
    fn as_filter_is_exact_match() -> SharedResult<()> {
        let subject = Subject::new("sandbox", Version::V0, "env.created")?;
        let filter = subject.as_filter();
        assert_eq!(filter.as_str(), "sandbox.v0.env.created");
        assert!(filter.matches(&subject));
        assert!(!filter.matches(&Subject::new("sandbox", Version::V0, "env.ready")?));
        Ok(())
    }
}
