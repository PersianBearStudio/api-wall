//! User-defined OpenAI-compatible profiles.
//!
//! Strictly declarative: a base URL, an auth scheme, and two paths. No script, no plugin, no
//! user code. That is deliberate — loading arbitrary code into the process that holds the keys
//! is not a boundary any sandbox makes acceptable (ADR-0013).

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, Support, ValidationInfo,
};

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct CustomProfile {
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    pub auth: ProfileAuth,
    #[serde(default = "default_validation_path")]
    pub validation_path: String,
    #[serde(default)]
    pub docs_url: Option<String>,
    /// Explicit opt-in required before a profile may target localhost or a private network.
    #[serde(default)]
    pub allow_private_network: bool,
    /// Explicit opt-in for plain-HTTP endpoints such as a gateway on the local machine.
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "name")]
pub enum ProfileAuth {
    Bearer,
    Header(String),
}

fn default_validation_path() -> String {
    "/v1/models".to_string()
}

impl CustomProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || !self.id.starts_with("custom:") {
            return Err("a custom profile id must begin with 'custom:'".into());
        }
        if !self.validation_path.starts_with('/') {
            return Err("the validation path must start with '/'".into());
        }
        match &self.auth {
            ProfileAuth::Header(name) => {
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return Err("the auth header name is not a valid HTTP header".into());
                }
                let forbidden = [
                    "host",
                    "content-length",
                    "connection",
                    "transfer-encoding",
                    "te",
                    "upgrade",
                    "trailer",
                    "keep-alive",
                    "proxy-connection",
                    "proxy-authorization",
                ];
                if forbidden.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                    return Err("that header cannot carry a credential".into());
                }
            }
            ProfileAuth::Bearer => {}
        }
        Ok(())
    }

    pub fn scheme(&self) -> AuthScheme {
        match &self.auth {
            ProfileAuth::Bearer => AuthScheme::Bearer,
            ProfileAuth::Header(name) => AuthScheme::CustomHeader(name.clone()),
        }
    }

    /// The network policy a custom profile is allowed to use. Built-in adapters never get this
    /// relaxation; only an explicit per-profile opt-in stored inside the encrypted vault does.
    pub fn network_policy(&self) -> crate::NetworkPolicy {
        crate::NetworkPolicy {
            allow_private_network: self.allow_private_network,
            allow_insecure_http: self.allow_insecure_http,
        }
    }
}

pub struct GenericAdapter {
    profile: CustomProfile,
}

impl GenericAdapter {
    pub fn new(profile: CustomProfile) -> Self {
        GenericAdapter { profile }
    }
}

#[async_trait::async_trait]
impl ProviderAdapter for GenericAdapter {
    fn key(&self) -> &'static str {
        "generic"
    }
    fn display_name(&self) -> &'static str {
        "Custom OpenAI-compatible"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            connectivity: Support::Supported,
            credential_validation: Support::Supported,
            account_identity: Support::NotExposed,
            usage: Support::NotExposed,
            quota: Support::NotExposed,
            rate_limits: Support::Supported,
            billing: Support::NotExposed,
            models_catalog: Support::NotExposed,
        }
    }
    fn auth_scheme(&self) -> AuthScheme {
        self.profile.scheme()
    }
    fn allowed_hosts(&self) -> &'static [&'static str] {
        &[]
    }
    fn default_base_url(&self) -> &'static str {
        // Leaked once at construction time is not acceptable; callers must supply the base URL
        // through `AdapterConfig`. Returning an empty string makes a missing config obvious.
        ""
    }

    fn base_url(&self, cfg: &AdapterConfig) -> String {
        // A user-defined service carries its own endpoint: an explicit per-credential URL
        // wins, then the profile's saved base URL. Without the fallback, a credential created
        // without its own base_url would target an empty string and be refused by policy.
        cfg.base_url
            .clone()
            .unwrap_or_else(|| self.profile.base_url.clone())
    }

    async fn check_connectivity(
        &self,
        ctx: &AdapterCtx,
        cfg: &AdapterConfig,
    ) -> CapabilityResult<crate::ConnectivityInfo> {
        probe_connectivity(ctx, cfg, &self.base_url(cfg)).await
    }

    async fn validate_credential(
        &self,
        ctx: &AdapterCtx,
        cred: &CredentialMaterial<'_>,
        cfg: &AdapterConfig,
    ) -> CapabilityResult<ValidationInfo> {
        let response = match authed_get(
            ctx,
            self.key(),
            cred,
            cfg,
            &self.base_url(cfg),
            &self.profile.validation_path,
        )
        .await
        {
            CapabilityResult::Value(r) => r,
            other => return other.map_type(),
        };
        if let Some(err) = http_gate::<ValidationInfo>(response.status().as_u16(), "models") {
            return err;
        }
        CapabilityResult::Value(ValidationInfo {
            account_identity: None,
            detail: "accepted by a custom endpoint".into(),
        })
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<crate::RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
