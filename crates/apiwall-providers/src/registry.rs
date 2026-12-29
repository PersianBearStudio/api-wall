//! Adapter registry and the shipped provider catalogue.

use crate::adapters::cloudflare::Cloudflare;
use crate::adapters::deepseek::DeepSeek;
use crate::adapters::generic::{CustomProfile, GenericAdapter};
use crate::adapters::github::GitHub;
use crate::adapters::nvidia::Nvidia;
use crate::adapters::openai::OpenAi;
use crate::services;
use crate::{Capabilities, ProviderAdapter, Support};

/// Capabilities for a service API Wall recognises but has no adapter for. Everything is
/// `Unknown`, not `NotExposed`: "not determined" is the honest answer, because the service
/// might well expose usage or identity — we simply cannot say.
pub const UNMANAGED: Capabilities = Capabilities {
    connectivity: Support::Unknown,
    credential_validation: Support::Unknown,
    account_identity: Support::Unknown,
    usage: Support::Unknown,
    quota: Support::Unknown,
    rate_limits: Support::Unknown,
    billing: Support::Unknown,
    models_catalog: Support::Unknown,
};

/// A provider the application knows about before the user adds anything.
pub struct CatalogEntry {
    pub id: &'static str,
    pub display_name: &'static str,
    pub adapter_key: &'static str,
    pub default_base_url: &'static str,
    pub docs_url: &'static str,
    pub capabilities: Capabilities,
}

pub fn catalog() -> Vec<CatalogEntry> {
    let entries: Vec<(&'static str, Box<dyn ProviderAdapter>, &'static str)> = vec![
        (
            "openai",
            Box::new(OpenAi),
            "https://platform.openai.com/docs/api-reference",
        ),
        (
            "deepseek",
            Box::new(DeepSeek),
            "https://api-docs.deepseek.com",
        ),
        ("nvidia", Box::new(Nvidia), "https://docs.nvidia.com/nim"),
        ("github", Box::new(GitHub), "https://docs.github.com/rest"),
        (
            "cloudflare",
            Box::new(Cloudflare),
            "https://developers.cloudflare.com/api",
        ),
    ];
    entries
        .into_iter()
        .map(|(id, adapter, docs)| CatalogEntry {
            id,
            display_name: adapter.display_name(),
            adapter_key: adapter.key(),
            default_base_url: adapter.default_base_url(),
            docs_url: docs,
            capabilities: adapter.capabilities(),
        })
        .collect()
}

/// Resolve an adapter for a stored provider id. Custom profiles must be supplied by the caller,
/// because their configuration lives in encrypted storage.
pub fn adapter_for(
    provider_id: &str,
    profile: Option<CustomProfile>,
) -> Option<Box<dyn ProviderAdapter>> {
    match provider_id {
        "openai" => Some(Box::new(OpenAi)),
        "deepseek" => Some(Box::new(DeepSeek)),
        "nvidia" => Some(Box::new(Nvidia)),
        "github" => Some(Box::new(GitHub)),
        "cloudflare" => Some(Box::new(Cloudflare)),
        id if id.starts_with("custom:") => {
            let profile = profile?;
            profile.validate().ok()?;
            Some(Box::new(GenericAdapter::new(profile)))
        }
        _ => None,
    }
}

/// Capabilities for a provider id, without constructing an adapter.
///
/// Recognised services without an adapter resolve to `UNMANAGED` rather than `None`: the
/// absence of an adapter is a fact about API Wall, not about the service, and callers use the
/// distinction to render "unsupported here" honestly.
pub fn capabilities_for(provider_id: &str) -> Option<Capabilities> {
    adapter_for(provider_id, None)
        .map(|a| a.capabilities())
        .or_else(|| {
            if is_known_service(provider_id) {
                Some(UNMANAGED)
            } else {
                None
            }
        })
}

/// Whether the application knows this service identifier at all: a built-in adapter, a
/// recognised service, or a user-defined profile. Credentials for unknown ids are still
/// storable (see the application layer); this predicate only answers "is it in the catalogue".
pub fn is_known_service(provider_id: &str) -> bool {
    adapter_for(provider_id, None).is_some()
        || provider_id.starts_with("custom:")
        || provider_id.starts_with("user:")
        || services::find(provider_id).is_some()
}

/// Display name for a service id: the adapter's name, the catalogue's name, or a fallback
/// derived from the id itself for user-defined services.
pub fn service_display_name(provider_id: &str) -> Option<String> {
    if let Some(entry) = catalog().into_iter().find(|e| e.id == provider_id) {
        return Some(entry.display_name.to_string());
    }
    if let Some(s) = services::find(provider_id) {
        return Some(s.display_name.to_string());
    }
    if let Some(rest) = provider_id.strip_prefix("custom:") {
        return Some(rest.to_string());
    }
    if let Some(rest) = provider_id.strip_prefix("user:") {
        return Some(rest.replace(['-', '_'], " "));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_covers_the_required_providers() {
        let ids: Vec<&str> = catalog().iter().map(|e| e.id).collect();
        for required in ["openai", "deepseek", "nvidia", "github", "cloudflare"] {
            assert!(
                ids.contains(&required),
                "{required} is missing from the catalogue"
            );
        }
    }

    #[test]
    fn recognised_services_are_known_but_unmanaged() {
        // A recognised service is storable and nameable but has no adapter: capabilities are
        // "not determined", never invented.
        assert!(is_known_service("stripe"));
        assert!(adapter_for("stripe", None).is_none());
        assert_eq!(capabilities_for("stripe"), Some(UNMANAGED));
        assert_eq!(service_display_name("stripe").as_deref(), Some("Stripe"));
        assert!(!is_known_service("totally-unknown-service"));
        assert_eq!(capabilities_for("totally-unknown-service"), None);
    }

    #[test]
    fn user_and_custom_ids_are_storable_names() {
        assert!(is_known_service("user:acme-corp"));
        assert_eq!(
            service_display_name("user:acme-corp").as_deref(),
            Some("acme corp")
        );
        assert!(is_known_service("custom:local-gateway"));
        assert_eq!(
            service_display_name("custom:local-gateway").as_deref(),
            Some("local-gateway")
        );
        assert_eq!(service_display_name("not-a-service"), None);
    }

    #[test]
    fn unknown_providers_do_not_resolve() {
        assert!(adapter_for("not-a-provider", None).is_none());
        assert!(
            adapter_for("custom:x", None).is_none(),
            "a custom profile must be supplied"
        );
    }

    #[test]
    fn built_in_adapters_declare_validation() {
        for entry in catalog() {
            assert_eq!(
                entry.capabilities.credential_validation,
                crate::Support::Supported,
                "{} must support validation",
                entry.id
            );
            assert!(!entry.default_base_url.is_empty());
        }
    }

    #[test]
    fn custom_profile_validation_rejects_bad_input() {
        let mut p = CustomProfile {
            id: "custom:local".into(),
            display_name: "Local".into(),
            base_url: "http://127.0.0.1:8000".into(),
            auth: crate::adapters::generic::ProfileAuth::Bearer,
            validation_path: "/v1/models".into(),
            docs_url: None,
            allow_private_network: false,
            allow_insecure_http: false,
        };
        assert!(p.validate().is_ok());
        p.validation_path = "v1/models".into();
        assert!(p.validate().is_err());
        p.validation_path = "/v1/models".into();
        p.auth = crate::adapters::generic::ProfileAuth::Header("Host".into());
        assert!(p.validate().is_err());
        p.auth = crate::adapters::generic::ProfileAuth::Header("Connection".into());
        assert!(p.validate().is_err());
        p.auth = crate::adapters::generic::ProfileAuth::Header("x-api-key".into());
        assert!(p.validate().is_ok());
        p.id = "local".into();
        assert!(p.validate().is_err());
    }
}
