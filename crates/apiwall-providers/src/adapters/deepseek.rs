//! DeepSeek.
//!
//! DeepSeek exposes an OpenAI-compatible surface for validation and a dedicated balance
//! endpoint. It publishes no usage or billing API, so those are declared `NotExposed` rather
//! than guessed at.

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, QuotaReport, Support, ValidationInfo,
};

pub struct DeepSeek;

#[async_trait::async_trait]
impl ProviderAdapter for DeepSeek {
    fn key(&self) -> &'static str {
        "deepseek"
    }
    fn display_name(&self) -> &'static str {
        "DeepSeek"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            connectivity: Support::Supported,
            credential_validation: Support::Supported,
            account_identity: Support::NotExposed,
            usage: Support::NotExposed,
            quota: Support::Supported,
            rate_limits: Support::NotExposed,
            billing: Support::NotExposed,
            models_catalog: Support::Supported,
        }
    }
    fn auth_scheme(&self) -> AuthScheme {
        AuthScheme::Bearer
    }
    fn allowed_hosts(&self) -> &'static [&'static str] {
        &["api.deepseek.com"]
    }
    fn default_base_url(&self) -> &'static str {
        "https://api.deepseek.com"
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
            match authed_get(ctx, self.key(), cred, cfg, &self.base_url(cfg), "/models").await {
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

    async fn quota(
        &self,
        ctx: &AdapterCtx,
        cred: &CredentialMaterial<'_>,
        cfg: &AdapterConfig,
    ) -> CapabilityResult<QuotaReport> {
        let response = match authed_get(
            ctx,
            self.key(),
            cred,
            cfg,
            &self.base_url(cfg),
            "/user/balance",
        )
        .await
        {
            CapabilityResult::Value(r) => r,
            other => return other.map_type(),
        };
        if let Some(err) = http_gate::<QuotaReport>(response.status().as_u16(), "balance") {
            return err;
        }
        let body = match crate::http::read_json(response).await {
            Ok(v) => v,
            Err(e) => return e.map_type(),
        };
        // balance_infos[0].total_balance is a decimal string in the account currency.
        let info = body
            .get("balance_infos")
            .and_then(|b| b.as_array())
            .and_then(|a| a.first());
        let currency = info
            .and_then(|i| i.get("currency"))
            .and_then(|c| c.as_str())
            .unwrap_or("USD")
            .to_string();
        let micros = info
            .and_then(|i| i.get("total_balance"))
            .and_then(|t| t.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .map(|f| (f * 1_000_000.0) as i64);
        CapabilityResult::Value(QuotaReport {
            metric: "balance".into(),
            limit: None,
            used: micros,
            unit: Some(format!("micro_{}", currency.to_lowercase())),
            resets_at: None,
        })
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<crate::RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
