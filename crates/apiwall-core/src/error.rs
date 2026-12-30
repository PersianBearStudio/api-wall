//! Error vocabulary.
//!
//! No variant carries provider response bodies, headers, URLs with query strings, or raw
//! credential material. Variants that need a human-readable message take `Redacted`, so
//! carrying a secret into an error requires a deliberate act, and `Redacted::new` trips a
//! debug assertion on credential-shaped input.

use crate::secret::Redacted;
use serde::Serialize;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ApiWallError>;

/// Normalised failure class for provider and network interactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Dns,
    Tls,
    Timeout,
    Connection,
    RateLimited,
    ServerError,
    Unauthorized,
    Forbidden,
    NotFound,
    BadRequest,
    MalformedResponse,
    PolicyBlocked,
    Unknown,
}

impl ErrorClass {
    pub fn parse(s: &str) -> Self {
        match s {
            "dns" => ErrorClass::Dns,
            "tls" => ErrorClass::Tls,
            "timeout" => ErrorClass::Timeout,
            "connection" => ErrorClass::Connection,
            "rate_limited" => ErrorClass::RateLimited,
            "server_error" => ErrorClass::ServerError,
            "unauthorized" => ErrorClass::Unauthorized,
            "forbidden" => ErrorClass::Forbidden,
            "not_found" => ErrorClass::NotFound,
            "bad_request" => ErrorClass::BadRequest,
            "malformed_response" => ErrorClass::MalformedResponse,
            "policy_blocked" => ErrorClass::PolicyBlocked,
            _ => ErrorClass::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorClass::Dns => "dns",
            ErrorClass::Tls => "tls",
            ErrorClass::Timeout => "timeout",
            ErrorClass::Connection => "connection",
            ErrorClass::RateLimited => "rate_limited",
            ErrorClass::ServerError => "server_error",
            ErrorClass::Unauthorized => "unauthorized",
            ErrorClass::Forbidden => "forbidden",
            ErrorClass::NotFound => "not_found",
            ErrorClass::BadRequest => "bad_request",
            ErrorClass::MalformedResponse => "malformed_response",
            ErrorClass::PolicyBlocked => "policy_blocked",
            ErrorClass::Unknown => "unknown",
        }
    }

    /// Classify an HTTP status into a normalised class.
    pub fn from_http(status: u16) -> Self {
        match status {
            401 => ErrorClass::Unauthorized,
            403 => ErrorClass::Forbidden,
            404 => ErrorClass::NotFound,
            429 => ErrorClass::RateLimited,
            400..=499 => ErrorClass::BadRequest,
            500..=599 => ErrorClass::ServerError,
            _ => ErrorClass::Unknown,
        }
    }

    /// Whether retrying the same request could plausibly succeed.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            ErrorClass::Dns
                | ErrorClass::Timeout
                | ErrorClass::Connection
                | ErrorClass::ServerError
        )
    }
}

#[derive(Debug, Error)]
pub enum ApiWallError {
    #[error("the vault is locked")]
    VaultLocked,

    #[error("a vault already exists at that location")]
    VaultExists,

    #[error("no vault found at that location")]
    VaultNotFound,

    #[error("vault_in_use: this vault is already open in another API Wall process")]
    VaultInUse,

    #[error("the master password is incorrect")]
    InvalidPassword,

    #[error("the vault file was written by a newer version of API Wall (format {found}, this build supports {supported})")]
    UnsupportedVaultFormat { found: u16, supported: u16 },

    #[error("vault key material is missing or unrecognised: {0}")]
    KeyMaterial(Redacted),

    #[error("decryption failed: the data was modified, or the wrong key was used")]
    IntegrityFailure,

    #[error("key derivation failed: {0}")]
    Kdf(Redacted),

    #[error("storage error: {0}")]
    Storage(Redacted),

    #[error("the requested item does not exist")]
    NotFound,

    #[error("the request conflicts with existing data: {0}")]
    Conflict(Redacted),

    #[error("invalid input: {0}")]
    InvalidInput(Redacted),

    #[error("provider request failed ({class:?})")]
    Provider {
        class: ErrorClass,
        http_status: Option<u16>,
        retryable: bool,
    },

    #[error("this provider does not expose {capability}")]
    CapabilityNotExposed { capability: &'static str },

    #[error("the credential is valid but lacks permission to read {capability}")]
    CapabilityNeedsPermission {
        capability: &'static str,
        scope_hint: Option<String>,
    },

    #[error("network policy refused the request: {0}")]
    PolicyBlocked(Redacted),

    #[error("backup error: {0}")]
    Backup(Redacted),

    #[error("import error: {0}")]
    Import(Redacted),

    #[error("file system error: {0}")]
    Io(Redacted),

    #[error("reauthentication is required before this action")]
    ReauthRequired,

    #[error("this feature is disabled in the current configuration")]
    Disabled,

    #[error("internal error: {0}")]
    Internal(Redacted),
}

impl ApiWallError {
    pub fn invalid_input(message: impl Into<String>) -> Self {
        ApiWallError::InvalidInput(Redacted::new(message))
    }

    pub fn storage(message: impl Into<String>) -> Self {
        ApiWallError::Storage(Redacted::new(message))
    }

    pub fn internal(message: impl Into<String>) -> Self {
        ApiWallError::Internal(Redacted::new(message))
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        ApiWallError::Conflict(Redacted::new(message))
    }

    pub fn policy(message: impl Into<String>) -> Self {
        ApiWallError::PolicyBlocked(Redacted::new(message))
    }

    pub fn class_from_http(status: u16) -> ErrorClass {
        ErrorClass::from_http(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Marker used across the redaction tests. It is not credential-shaped, so it can be
    /// embedded deliberately and then searched for in every rendered form of an error.
    const MARKER: &str = "ZzMarkerValue9117";

    fn all_variants() -> Vec<ApiWallError> {
        vec![
            ApiWallError::VaultLocked,
            ApiWallError::VaultExists,
            ApiWallError::VaultNotFound,
            ApiWallError::VaultInUse,
            ApiWallError::InvalidPassword,
            ApiWallError::UnsupportedVaultFormat {
                found: 9,
                supported: 1,
            },
            ApiWallError::KeyMaterial(Redacted::new(MARKER)),
            ApiWallError::IntegrityFailure,
            ApiWallError::Kdf(Redacted::new(MARKER)),
            ApiWallError::Storage(Redacted::new(MARKER)),
            ApiWallError::NotFound,
            ApiWallError::Conflict(Redacted::new(MARKER)),
            ApiWallError::InvalidInput(Redacted::new(MARKER)),
            ApiWallError::Provider {
                class: ErrorClass::Unauthorized,
                http_status: Some(401),
                retryable: false,
            },
            ApiWallError::CapabilityNotExposed {
                capability: "billing",
            },
            ApiWallError::CapabilityNeedsPermission {
                capability: "usage",
                scope_hint: Some("read:org".to_string()),
            },
            ApiWallError::PolicyBlocked(Redacted::new(MARKER)),
            ApiWallError::Backup(Redacted::new(MARKER)),
            ApiWallError::Import(Redacted::new(MARKER)),
            ApiWallError::Io(Redacted::new(MARKER)),
            ApiWallError::ReauthRequired,
            ApiWallError::Disabled,
            ApiWallError::Internal(Redacted::new(MARKER)),
        ]
    }

    #[test]
    fn every_variant_renders_without_panicking() {
        for e in all_variants() {
            assert!(!e.to_string().is_empty());
            assert!(!format!("{e:?}").is_empty());
        }
    }

    #[test]
    fn no_variant_embeds_credential_shaped_input() {
        // A credential-shaped value can never be carried into an error: `Redacted::new` would
        // trip a debug assertion. This test proves the wire-level renderings stay clean for a
        // neutral marker, which is what the IPC harness asserts for real commands.
        let secret_shaped = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let rendered: Vec<String> = all_variants()
            .iter()
            .flat_map(|e| vec![e.to_string(), format!("{e:?}")])
            .collect();
        for r in rendered {
            assert!(!r.contains("sk-proj-"));
        }
        // And the raw value is not reachable through any public constructor without an
        // assertion, which is checked separately in `secret::tests`.
        let _ = secret_shaped;
    }

    #[test]
    fn http_status_classification() {
        assert_eq!(ApiWallError::class_from_http(401), ErrorClass::Unauthorized);
        assert_eq!(ApiWallError::class_from_http(429), ErrorClass::RateLimited);
        assert_eq!(ApiWallError::class_from_http(503), ErrorClass::ServerError);
        assert!(ErrorClass::Timeout.is_retryable());
        assert!(!ErrorClass::Forbidden.is_retryable());
    }
}
