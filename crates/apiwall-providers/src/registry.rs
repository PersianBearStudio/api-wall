//! Adapter registry and the shipped provider catalogue.

use crate::adapters::cloudflare::Cloudflare;
use crate::adapters::deepseek::DeepSeek;
use crate::adapters::generic::{CustomProfile, GenericAdapter};
use crate::adapters::github::GitHub;
use crate::adapters::nvidia::Nvidia;
use crate::adapters::openai::OpenAi;
use crate::{Capabilities, ProviderAdapter};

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
pub fn capabilities_for(provider_id: &str) -> Option<Capabilities> {
    adapter_for(provider_id, None)
        .map(|a| a.capabilities())
        .or_else(|| {
            if provider_id.starts_with("custom:") {
                Some(
                    GenericAdapter::new(CustomProfile {
                        id: provider_id.to_string(),
                        display_name: "Custom".into(),
                        base_url: String::new(),
                        auth: crate::adapters::generic::ProfileAuth::Bearer,
                        validation_path: "/v1/models".into(),
                        docs_url: None,
                    })
                    .capabilities(),
                )
            } else {
                None
            }
        })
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
        };
        assert!(p.validate().is_ok());
        p.validation_path = "v1/models".into();
        assert!(p.validate().is_err());
        p.validation_path = "/v1/models".into();
        p.auth = crate::adapters::generic::ProfileAuth::Header("Host".into());
        assert!(p.validate().is_err());
        p.auth = crate::adapters::generic::ProfileAuth::Header("x-api-key".into());
        assert!(p.validate().is_ok());
        p.id = "local".into();
        assert!(p.validate().is_err());
    }
}
