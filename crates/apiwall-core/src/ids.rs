//! Identifier helpers and the owner taxonomy used by the key derivation.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Generate a time-sortable v7 UUID.
///
/// v7 was chosen over v4 so that primary keys sort by creation time, which keeps index
/// locality good and makes range scans over "recent" records cheap without a secondary index.
pub fn new_id() -> Uuid {
    Uuid::now_v7()
}

/// What a piece of encrypted data belongs to.
///
/// This participates in the key derivation context, so it is part of the cryptographic
/// definition of a record rather than only a storage detail: changing it changes the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    Workspace,
    Credential,
    ProviderAccount,
    Tag,
    Audit,
    Setting,
}

impl OwnerKind {
    /// Stable wire encoding used inside the canonical context. Never change these strings.
    pub fn as_str(self) -> &'static str {
        match self {
            OwnerKind::Workspace => "workspace",
            OwnerKind::Credential => "credential",
            OwnerKind::ProviderAccount => "provider_account",
            OwnerKind::Tag => "tag",
            OwnerKind::Audit => "audit",
            OwnerKind::Setting => "setting",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_sortable() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b);
        // v7 embeds a timestamp, so later ids must not order before earlier ones.
        assert!(b >= a);
    }

    #[test]
    fn owner_kind_encoding_is_stable() {
        // These strings are embedded in derived keys. Changing one silently orphans data.
        assert_eq!(OwnerKind::Credential.as_str(), "credential");
        assert_eq!(OwnerKind::ProviderAccount.as_str(), "provider_account");
    }
}
