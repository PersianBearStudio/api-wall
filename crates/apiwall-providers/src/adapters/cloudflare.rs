//! Cloudflare.
//!
//! `GET /client/v4/user/tokens/verify` is purpose-built for credential validation and reports
//! the token status. Account analytics exist through the GraphQL API and are permission-gated;
//! this build does not implement that query, so usage is declared `NotExposed` rather than
//! pretending to have failed.

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, Support, ValidationInfo,
};

pub struct Cloudflare;

#[async_trait::async_trait]
impl ProviderAdapter for Cloudflare {
    fn key(&self) -> &'static str {
        "cloudflare"
    }
    fn display_name(&self) -> &'static str {
        "Cloudflare"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            connectivity: Support::Supported,
            credential_validation: Support::Supported,
            account_identity: Support::Supported,
            usage: Support::NotExposed,
            quota: Support::NotExposed,
            rate_limits: Support::Supported,
            billing: Support::NotExposed,
            models_catalog: Support::NotExposed,
        }
    }
    fn auth_scheme(&self) -> AuthScheme {
        AuthScheme::Bearer
    }
    fn allowed_hosts(&self) -> &'static [&'static str] {
        &["api.cloudflare.com"]
    }
    fn default_base_url(&self) -> &'static str {
        "https://api.cloudflare.com"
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
            "/client/v4/user/tokens/verify",
        )
        .await
        {
            CapabilityResult::Value(r) => r,
            other => return other.map_type(),
        };
        if let Some(err) = http_gate::<ValidationInfo>(response.status().as_u16(), "the token") {
            return err;
        }
        let body = match crate::http::read_json(response).await {
            Ok(v) => v,
            Err(e) => return e.map_type(),
        };
        let success = body
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let status = body
            .get("result")
            .and_then(|r| r.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if !success || status != "active" {
            // A token that verifies but is not active is a real answer, not a transport error.
            return CapabilityResult::Failed {
                class: apiwall_core::ErrorClass::Unauthorized,
                retryable: false,
                http_status: Some(200),
            };
        }
        CapabilityResult::Value(ValidationInfo {
            account_identity: None,
            detail: format!("token status: {status}"),
        })
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<crate::RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
