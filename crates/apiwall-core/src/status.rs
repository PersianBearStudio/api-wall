//! Credential health vocabulary.
//!
//! Every value here maps to exactly one label, colour, and next-action hint in the UI. The
//! three failure states are kept apart on purpose: "the provider does not expose this", "your
//! credential lacks permission", and "the call failed" are different facts and must not be
//! flattened into one red badge.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    /// Never checked, or checked so long ago that the result is not trusted.
    Unvalidated,
    Valid,
    /// Valid but expiring within the configured warning window.
    ExpiringSoon,
    Expired,
    /// The provider rejected the credential outright.
    Invalid,
    /// The provider reports the credential as revoked.
    Revoked,
    /// The credential works but cannot see the requested resource.
    InsufficientPermission,
    RateLimited,
    /// The host could not be reached, or TLS failed.
    Unreachable,
    /// Reached the provider and got a server-side error.
    ProviderError,
    Unknown,
}

impl CredentialStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialStatus::Unvalidated => "unvalidated",
            CredentialStatus::Valid => "valid",
            CredentialStatus::ExpiringSoon => "expiring_soon",
            CredentialStatus::Expired => "expired",
            CredentialStatus::Invalid => "invalid",
            CredentialStatus::Revoked => "revoked",
            CredentialStatus::InsufficientPermission => "insufficient_permission",
            CredentialStatus::RateLimited => "rate_limited",
            CredentialStatus::Unreachable => "unreachable",
            CredentialStatus::ProviderError => "provider_error",
            CredentialStatus::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "valid" => CredentialStatus::Valid,
            "expiring_soon" => CredentialStatus::ExpiringSoon,
            "expired" => CredentialStatus::Expired,
            "invalid" => CredentialStatus::Invalid,
            "revoked" => CredentialStatus::Revoked,
            "insufficient_permission" => CredentialStatus::InsufficientPermission,
            "rate_limited" => CredentialStatus::RateLimited,
            "unreachable" => CredentialStatus::Unreachable,
            "provider_error" => CredentialStatus::ProviderError,
            "unknown" => CredentialStatus::Unknown,
            _ => CredentialStatus::Unvalidated,
        }
    }

    /// Whether the status represents a working credential.
    pub fn is_healthy(self) -> bool {
        matches!(
            self,
            CredentialStatus::Valid | CredentialStatus::ExpiringSoon
        )
    }

    /// Whether the credential needs the user's attention.
    pub fn needs_attention(self) -> bool {
        matches!(
            self,
            CredentialStatus::Expired
                | CredentialStatus::Invalid
                | CredentialStatus::Revoked
                | CredentialStatus::InsufficientPermission
        )
    }
}

/// Derive a status from an expiry timestamp, used when no validation result exists yet.
pub fn status_from_expiry(
    expires_at: Option<i64>,
    now_ms: i64,
    warn_days: i64,
) -> CredentialStatus {
    match expires_at {
        None => CredentialStatus::Unvalidated,
        Some(exp) if exp <= now_ms => CredentialStatus::Expired,
        Some(exp) if exp - now_ms <= warn_days * crate::time::DAY_MS => {
            CredentialStatus::ExpiringSoon
        }
        Some(_) => CredentialStatus::Valid,
    }
}

/// Statuses that a provider call can produce, used when recording a validation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityOutcome {
    Ok,
    Unreachable,
    TlsError,
    Timeout,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    Ok,
    Invalid,
    InsufficientScope,
    Revoked,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::DAY_MS;

    #[test]
    fn status_round_trips_through_strings() {
        for s in [
            CredentialStatus::Unvalidated,
            CredentialStatus::Valid,
            CredentialStatus::InsufficientPermission,
            CredentialStatus::RateLimited,
            CredentialStatus::ProviderError,
        ] {
            assert_eq!(CredentialStatus::parse(s.as_str()), s);
        }
        assert_eq!(
            CredentialStatus::parse("nonsense"),
            CredentialStatus::Unvalidated
        );
    }

    #[test]
    fn expiry_drives_status_when_unverified() {
        let now = 1_000 * DAY_MS;
        assert_eq!(
            status_from_expiry(None, now, 14),
            CredentialStatus::Unvalidated
        );
        assert_eq!(
            status_from_expiry(Some(now - 1), now, 14),
            CredentialStatus::Expired
        );
        assert_eq!(
            status_from_expiry(Some(now + 3 * DAY_MS), now, 14),
            CredentialStatus::ExpiringSoon
        );
        assert_eq!(
            status_from_expiry(Some(now + 60 * DAY_MS), now, 14),
            CredentialStatus::Valid
        );
    }
}
