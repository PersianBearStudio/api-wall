//! GitHub.
//!
//! GitHub is the richest adapter: `GET /user` proves the token and names the account, and
//! `GET /rate_limit` reports live limits. Billing endpoints exist but are gated by token scope,
//! which is exactly the case the `NeedsPermission` state exists for.

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, RateLimitInfo, Support, ValidationInfo,
};

pub struct GitHub;

#[async_trait::async_trait]
impl ProviderAdapter for GitHub {
    fn key(&self) -> &'static str {
        "github"
    }
    fn display_name(&self) -> &'static str {
        "GitHub"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            connectivity: Support::Supported,
            credential_validation: Support::Supported,
            account_identity: Support::Supported,
            usage: Support::RequiresElevatedPermission,
            quota: Support::NotExposed,
            rate_limits: Support::Supported,
            billing: Support::RequiresElevatedPermission,
            models_catalog: Support::NotExposed,
        }
    }
    fn auth_scheme(&self) -> AuthScheme {
        AuthScheme::Bearer
    }
    fn allowed_hosts(&self) -> &'static [&'static str] {
        &["api.github.com"]
    }
    fn default_base_url(&self) -> &'static str {
        "https://api.github.com"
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
        let response =
            match authed_get(ctx, self.key(), cred, cfg, &self.base_url(cfg), "/user").await {
                CapabilityResult::Value(r) => r,
                other => return other.map_type(),
            };
        if let Some(err) =
            http_gate::<ValidationInfo>(response.status().as_u16(), "the user profile")
        {
            return err;
        }
        let body = match crate::http::read_json(response).await {
            Ok(v) => v,
            Err(e) => return e.map_type(),
        };
        let login = body
            .get("login")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        CapabilityResult::Value(ValidationInfo {
            detail: match &login {
                Some(l) => format!("authenticated as {l}"),
                None => "accepted".to_string(),
            },
            account_identity: login,
        })
    }

    async fn rate_limits(
        &self,
        ctx: &AdapterCtx,
        cred: &CredentialMaterial<'_>,
        cfg: &AdapterConfig,
    ) -> CapabilityResult<RateLimitInfo> {
        let response = match authed_get(
            ctx,
            self.key(),
            cred,
            cfg,
            &self.base_url(cfg),
            "/rate_limit",
        )
        .await
        {
            CapabilityResult::Value(r) => r,
            other => return other.map_type(),
        };
        if let Some(err) = http_gate::<RateLimitInfo>(response.status().as_u16(), "rate limits") {
            return err;
        }
        let body = match crate::http::read_json(response).await {
            Ok(v) => v,
            Err(e) => return e.map_type(),
        };
        let core = body.get("resources").and_then(|r| r.get("core"));
        CapabilityResult::Value(RateLimitInfo {
            endpoint_class: "core".into(),
            limit: core.and_then(|c| c.get("limit")).and_then(|v| v.as_i64()),
            remaining: core
                .and_then(|c| c.get("remaining"))
                .and_then(|v| v.as_i64()),
            reset_at: core
                .and_then(|c| c.get("reset"))
                .and_then(|v| v.as_i64())
                .map(|s| s * 1000),
            retry_after_s: None,
        })
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
