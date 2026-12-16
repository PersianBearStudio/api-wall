//! OpenAI.
//!
//! Verified surface: `GET /v1/models` accepts a user or project key and is the cheapest way to
//! prove a key is live. Usage and cost endpoints live under `/v1/organization/*` and require an
//! admin key, so they are declared as elevated rather than assumed.

use super::{authed_get, probe_connectivity};
use crate::{
    http_gate, AdapterConfig, AdapterCtx, AuthScheme, Capabilities, CapabilityResult,
    CredentialMaterial, ProviderAdapter, Support, UsageReport, ValidationInfo,
};

pub struct OpenAi;

#[async_trait::async_trait]
impl ProviderAdapter for OpenAi {
    fn key(&self) -> &'static str {
        "openai"
    }

    fn display_name(&self) -> &'static str {
        "OpenAI"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            connectivity: Support::Supported,
            credential_validation: Support::Supported,
            account_identity: Support::NotExposed,
            usage: Support::RequiresElevatedPermission,
            quota: Support::NotExposed,
            rate_limits: Support::Supported,
            billing: Support::RequiresElevatedPermission,
            models_catalog: Support::Supported,
        }
    }

    fn auth_scheme(&self) -> AuthScheme {
        AuthScheme::Bearer
    }

    fn allowed_hosts(&self) -> &'static [&'static str] {
        &["api.openai.com"]
    }

    fn default_base_url(&self) -> &'static str {
        "https://api.openai.com"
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

    async fn usage(
        &self,
        ctx: &AdapterCtx,
        cred: &CredentialMaterial<'_>,
        cfg: &AdapterConfig,
        window_start: i64,
        window_end: i64,
    ) -> CapabilityResult<Vec<UsageReport>> {
        let path = format!(
            "/v1/organization/usage/completions?start_time={}&end_time={}&bucket_width=1d",
            window_start / 1000,
            window_end / 1000
        );
        let response =
            match authed_get(ctx, self.key(), cred, cfg, &self.base_url(cfg), &path).await {
                CapabilityResult::Value(r) => r,
                other => return other.map_type(),
            };
        if let Some(err) = http_gate::<Vec<UsageReport>>(response.status().as_u16(), "usage") {
            return err;
        }
        let body = match crate::http::read_json(response).await {
            Ok(v) => v,
            Err(e) => return e.map_type(),
        };
        let mut out = Vec::new();
        if let Some(buckets) = body.get("data").and_then(|d| d.as_array()) {
            for bucket in buckets {
                let start = bucket
                    .get("start_time")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(window_start / 1000)
                    * 1000;
                let end = bucket.get("end_time").and_then(|v| v.as_i64()).unwrap_or(0) * 1000;
                let mut totals = std::collections::BTreeMap::new();
                if let Some(results) = bucket.get("results").and_then(|r| r.as_array()) {
                    for r in results {
                        for (key, metric) in [
                            ("input_tokens", "tokens_in"),
                            ("output_tokens", "tokens_out"),
                            ("num_model_requests", "requests"),
                        ] {
                            if let Some(v) = r.get(key).and_then(|v| v.as_i64()) {
                                *totals.entry(metric).or_insert(0) += v;
                            }
                        }
                    }
                }
                for (metric, value) in totals {
                    out.push(UsageReport {
                        metric: metric.to_string(),
                        value,
                        unit: Some("count".into()),
                        window_start: start,
                        window_end: end,
                        granularity: "day".into(),
                        source: "api".into(),
                    });
                }
            }
        }
        CapabilityResult::Value(out)
    }

    fn rate_limits_from_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<crate::RateLimitInfo> {
        crate::http::parse_rate_limit_headers(headers, apiwall_core::now_millis())
    }
}
