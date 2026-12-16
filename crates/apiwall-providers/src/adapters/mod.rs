//! Built-in adapters and the shared request path.
//!
//! Every adapter goes through `authed_get` so that URL policy, redirect refusal, timeout, body
//! cap, and error classification are identical everywhere. An adapter that built its own
//! request would be a review failure, and a test asserts the client is only constructed in
//! `http.rs`.

pub mod cloudflare;
pub mod deepseek;
pub mod generic;
pub mod github;
pub mod nvidia;
pub mod openai;

use crate::{
    net_error, ssrf, AdapterConfig, AdapterCtx, CapabilityResult, ConnectivityInfo,
    CredentialMaterial,
};
use apiwall_core::ErrorClass;

/// Build, authorize, and send a GET through the policy-enforcing client.
pub async fn authed_get(
    ctx: &AdapterCtx,
    adapter_key: &str,
    cred: &CredentialMaterial<'_>,
    cfg: &AdapterConfig,
    base: &str,
    path: &str,
) -> CapabilityResult<reqwest::Response> {
    if ctx.offline {
        return CapabilityResult::Failed {
            class: ErrorClass::Connection,
            retryable: true,
            http_status: None,
        };
    }
    let url = join(base, path);
    if ssrf::validate_url(&url, cfg.policy).is_err() {
        return CapabilityResult::Failed {
            class: ErrorClass::PolicyBlocked,
            retryable: false,
            http_status: None,
        };
    }
    let request = ctx.client.get(&url);
    let request = match cred.apply(adapter_key, request) {
        Ok(r) => r,
        Err(e) => return e.map_type(),
    };
    match request.send().await {
        Ok(response) => CapabilityResult::Value(response),
        Err(e) => CapabilityResult::Failed {
            class: net_error(&e),
            retryable: e.is_timeout() || e.is_connect(),
            http_status: None,
        },
    }
}

pub async fn public_get(
    ctx: &AdapterCtx,
    cfg: &AdapterConfig,
    base: &str,
    path: &str,
) -> CapabilityResult<reqwest::Response> {
    if ctx.offline {
        return CapabilityResult::Failed {
            class: ErrorClass::Connection,
            retryable: true,
            http_status: None,
        };
    }
    let url = join(base, path);
    if ssrf::validate_url(&url, cfg.policy).is_err() {
        return CapabilityResult::Failed {
            class: ErrorClass::PolicyBlocked,
            retryable: false,
            http_status: None,
        };
    }
    match ctx.client.get(&url).send().await {
        Ok(response) => CapabilityResult::Value(response),
        Err(e) => CapabilityResult::Failed {
            class: net_error(&e),
            retryable: e.is_timeout() || e.is_connect(),
            http_status: None,
        },
    }
}

/// Reachability probe with no credential. Any HTTP response means the host answered, which is
/// exactly what "connectivity" means; authorization is a separate question.
pub async fn probe_connectivity(
    ctx: &AdapterCtx,
    cfg: &AdapterConfig,
    base: &str,
) -> CapabilityResult<ConnectivityInfo> {
    let started = std::time::Instant::now();
    match public_get(ctx, cfg, base, "").await {
        CapabilityResult::Value(_) => CapabilityResult::Value(ConnectivityInfo {
            latency_ms: started.elapsed().as_millis() as u64,
        }),
        other => other.map_type(),
    }
}

fn join(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}
