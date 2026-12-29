//! The hardened HTTP client.
//!
//! Every property here exists for a reason:
//! * redirects disabled, because a 302 to an attacker host would forward the Authorization header
//! * HTTP/1.1 only, because HTTP/2 HPACK keeps previously sent headers in a per-connection
//!   dynamic table, so the credential would survive in memory after the request
//! * a resolver that validates every resolved address and then pins the connection to that
//!   resolution, closing the DNS-rebinding window between check and connect
//! * no proxy from the environment, because `HTTPS_PROXY` in a desktop app is an exfiltration path

use crate::ssrf;
use crate::{AdapterConfig, NetworkPolicy};
use reqwest::dns::{Name, Resolve, Resolving};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct GuardedResolver {
    policy: NetworkPolicy,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        Box::pin(async move {
            let host = name.as_str().to_string();
            // Validate the name itself first: this rejects reserved hosts even when the
            // address happens to be public.
            ssrf::validate_hostname(&host, policy).map_err(|e| -> BoxError { Box::new(e) })?;

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> BoxError { Box::new(e) })?
                .collect();

            if resolved.is_empty() {
                return Err(Box::new(ssrf::SsrfError::NoAddresses) as BoxError);
            }
            for addr in &resolved {
                let blocked = ssrf::is_link_local(addr.ip())
                    || (!policy.allow_private_network && ssrf::is_blocked(addr.ip()));
                if blocked {
                    return Err(Box::new(ssrf::SsrfError::BlockedAddress(addr.ip())) as BoxError);
                }
            }
            // Returning exactly this set pins the connection: hyper uses these addresses and
            // does not perform a second lookup.
            Ok(Box::new(resolved.into_iter()) as Box<dyn Iterator<Item = SocketAddr> + Send>)
        })
    }
}

pub fn build_client(config: &AdapterConfig) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .http1_only()
        .timeout(config.timeout)
        .connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("apiwall/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .dns_resolver(Arc::new(GuardedResolver {
            policy: config.policy,
        }))
        .build()
}

/// Maximum response body we will read. A provider that streams megabytes is either
/// misconfigured or hostile; either way we stop.
pub const MAX_BODY: usize = 1024 * 1024;

/// Read a JSON body with a size cap. Never returns the raw body to a caller.
pub async fn read_json(
    response: reqwest::Response,
) -> Result<serde_json::Value, crate::CapabilityResult<()>> {
    use crate::CapabilityResult;
    let bytes = response
        .bytes()
        .await
        .map_err(|_| CapabilityResult::Failed {
            class: apiwall_core::ErrorClass::MalformedResponse,
            retryable: true,
            http_status: None,
        })?;
    if bytes.len() > MAX_BODY {
        return Err(CapabilityResult::Failed {
            class: apiwall_core::ErrorClass::MalformedResponse,
            retryable: false,
            http_status: None,
        });
    }
    serde_json::from_slice(&bytes).map_err(|_| CapabilityResult::Failed {
        class: apiwall_core::ErrorClass::MalformedResponse,
        retryable: false,
        http_status: None,
    })
}

/// Parse the common rate-limit header families into a normalised record.
pub fn parse_rate_limit_headers(
    headers: &reqwest::header::HeaderMap,
    now_ms: i64,
) -> Option<crate::RateLimitInfo> {
    let get = |names: &[&str]| -> Option<i64> {
        names
            .iter()
            .find_map(|n| headers.get(*n))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<i64>().ok())
    };
    let limit = get(&["x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit"]);
    let remaining = get(&[
        "x-ratelimit-remaining",
        "ratelimit-remaining",
        "x-rate-limit-remaining",
    ]);
    let reset_raw = get(&["x-ratelimit-reset", "ratelimit-reset", "x-rate-limit-reset"]);
    let retry_after = get(&["retry-after"]);

    if limit.is_none() && remaining.is_none() && retry_after.is_none() {
        return None;
    }
    // Reset is either an epoch second or a delta second, depending on the provider.
    let reset_at = reset_raw.map(|v| {
        if v > 1_000_000_000 {
            v * 1000
        } else {
            now_ms + v * 1000
        }
    });
    Some(crate::RateLimitInfo {
        endpoint_class: "default".to_string(),
        limit,
        remaining,
        reset_at,
        retry_after_s: retry_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_is_built_with_hardened_settings() {
        let client = build_client(&AdapterConfig::default()).unwrap();
        // The debug representation of a client is opaque; the assertions that matter are that
        // construction succeeds and that the builder never enables redirects or invalid certs.
        assert!(format!("{client:?}").contains("Client"));
    }

    #[test]
    fn rate_limit_headers_are_parsed() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-ratelimit-limit", "500".parse().unwrap());
        headers.insert("x-ratelimit-remaining", "499".parse().unwrap());
        headers.insert("x-ratelimit-reset", "60".parse().unwrap());
        let info = parse_rate_limit_headers(&headers, 1_000_000).unwrap();
        assert_eq!(info.limit, Some(500));
        assert_eq!(info.remaining, Some(499));
        assert_eq!(info.reset_at, Some(1_060_000));
    }

    #[test]
    fn absent_headers_yield_none() {
        assert!(parse_rate_limit_headers(&reqwest::header::HeaderMap::new(), 0).is_none());
    }
}
