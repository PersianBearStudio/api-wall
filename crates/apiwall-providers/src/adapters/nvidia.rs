//! NVIDIA NIM.
//!
//! NIM gateways expose an OpenAI-compatible model catalogue. There is no public usage, quota, or
//! billing API for a build.nvidia.com key, so those capabilities are declared unavailable
//! instead of being reported as failures.

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, Support, ValidationInfo,
};

pub struct Nvidia;

#[async_trait::async_trait]
impl ProviderAdapter for Nvidia {
    fn key(&self) -> &'static str {
        "nvidia"
    }
    fn display_name(&self) -> &'static str {
        "NVIDIA NIM"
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
            models_catalog: Support::Supported,
        }
    }
    fn auth_scheme(&self) -> AuthScheme {
        AuthScheme::Bearer
    }
    fn allowed_hosts(&self) -> &'static [&'static str] {
        &["integrate.api.nvidia.com"]
    }
    fn default_base_url(&self) -> &'static str {
        "https://integrate.api.nvidia.com"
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
            "/v1/models",
        )
        .await
        {
            CapabilityResult::Value(r) => r,
            other => return other.map_type(),
        };
        if let Some(err) = http_gate::<ValidationInfo>(response.status().as_u16(), "models") {
            return err;
        }
        let count = crate::http::read_json(response)
            .await
            .ok()
            .and_then(|v| v.get("data").and_then(|d| d.as_array()).map(|a| a.len()));
        CapabilityResult::Value(ValidationInfo {
            account_identity: None,
            detail: match count {
                Some(n) => format!("accepted; {n} models visible"),
                None => "accepted".to_string(),
            },
        })
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<crate::RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
