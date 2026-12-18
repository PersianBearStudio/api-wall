//! Provider adapters.
//!
//! Everything here is about *reading* a provider's state: connectivity, credential validity,
//! account identity, usage, quota, rate limits, billing. API Wall never proxies arbitrary
//! requests through a credential (ADR-0009).
//!
//! The three-state result type is the core of the design: "the provider does not expose this",
//! "your credential cannot see this", and "the call failed" are separate facts and the UI needs
//! to render them differently.

pub mod adapters;
pub mod detect;
pub mod http;
pub mod registry;
pub mod services;
pub mod ssrf;

use apiwall_core::ErrorClass;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Whether a capability is available at all for a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Supported,
    RequiresElevatedPermission,
    NotExposed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Capabilities {
    pub connectivity: Support,
    pub credential_validation: Support,
    pub account_identity: Support,
    pub usage: Support,
    pub quota: Support,
    pub rate_limits: Support,
    pub billing: Support,
    pub models_catalog: Support,
}

impl Capabilities {
    /// Minimal adapter: it can prove a credential is accepted and nothing else.
    pub const MINIMAL: Capabilities = Capabilities {
        connectivity: Support::Supported,
        credential_validation: Support::Supported,
        account_identity: Support::NotExposed,
        usage: Support::NotExposed,
        quota: Support::NotExposed,
        rate_limits: Support::Supported,
        billing: Support::NotExposed,
        models_catalog: Support::NotExposed,
    };
}

/// The outcome of asking a provider for one capability.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "value")]
pub enum CapabilityResult<T> {
    Value(T),
    /// The provider has no such endpoint, as far as we know. Not an error.
    NotExposed,
    /// The credential is accepted but cannot read this. A different remedy from a failure.
    NeedsPermission {
        scope_hint: Option<String>,
    },
    Failed {
        class: ErrorClass,
        retryable: bool,
        http_status: Option<u16>,
    },
}

impl<T> CapabilityResult<T> {
    pub fn is_value(&self) -> bool {
        matches!(self, CapabilityResult::Value(_))
    }

    pub fn as_value(&self) -> Option<&T> {
        match self {
            CapabilityResult::Value(v) => Some(v),
            _ => None,
        }
    }

    /// Re-type a result whose payload is not needed, preserving the three non-value states.
    pub fn map_type<U>(self) -> CapabilityResult<U> {
        match self {
            CapabilityResult::NotExposed => CapabilityResult::NotExposed,
            CapabilityResult::NeedsPermission { scope_hint } => {
                CapabilityResult::NeedsPermission { scope_hint }
            }
            CapabilityResult::Failed {
                class,
                retryable,
                http_status,
            } => CapabilityResult::Failed {
                class,
                retryable,
                http_status,
            },
            CapabilityResult::Value(_) => CapabilityResult::Failed {
                class: ErrorClass::Unknown,
                retryable: false,
                http_status: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthScheme {
    /// `Authorization: Bearer <credential>`
    Bearer,
    /// A fixed custom header carrying the raw credential, e.g. `x-api-key`.
    Header(&'static str),
    /// A header name chosen by a user profile. Only reachable through a custom profile.
    CustomHeader(String),
    /// `id:secret` in the credential, sent as HTTP basic auth.
    BasicSplit,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationInfo {
    /// Whatever the provider will tell us about whose credential this is.
    pub account_identity: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectivityInfo {
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountIdentity {
    pub id: String,
    pub display: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RateLimitInfo {
    pub endpoint_class: String,
    pub limit: Option<i64>,
    pub remaining: Option<i64>,
    pub reset_at: Option<i64>,
    pub retry_after_s: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageReport {
    pub metric: String,
    pub value: i64,
    pub unit: Option<String>,
    pub window_start: i64,
    pub window_end: i64,
    pub granularity: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuotaReport {
    pub metric: String,
    pub limit: Option<i64>,
    pub used: Option<i64>,
    pub unit: Option<String>,
    pub resets_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BillingReport {
    pub amount_micros: i64,
    pub currency: String,
    pub window_start: i64,
    pub window_end: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelInfo {
    pub id: String,
}

/// Network policy for a provider profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkPolicy {
    /// Off by default. Required for a self-hosted gateway on a private address, and never
    /// enabled for a built-in adapter.
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
}

/// Per-call adapter configuration supplied by the application layer.
#[derive(Debug, Clone)]
pub struct AdapterConfig {
    pub base_url: Option<String>,
    pub policy: NetworkPolicy,
    pub timeout: Duration,
}

impl Default for AdapterConfig {
    fn default() -> Self {
        AdapterConfig {
            base_url: None,
            policy: NetworkPolicy::default(),
            timeout: Duration::from_secs(15),
        }
    }
}

/// Context passed to every adapter call. Deliberately carries no logger that an adapter could
/// hand a header to.
pub struct AdapterCtx {
    pub client: reqwest::Client,
    pub policy: NetworkPolicy,
    pub now_ms: i64,
    pub offline: bool,
}

impl AdapterCtx {
    pub fn new(config: &AdapterConfig, now_ms: i64, offline: bool) -> Result<Self, reqwest::Error> {
        Ok(AdapterCtx {
            client: http::build_client(config)?,
            policy: config.policy,
            now_ms,
            offline,
        })
    }
}

/// Credential material handed to an adapter.
///
/// Implements no `Debug`, `Display`, or `Serialize` on purpose, and can only be applied to a
/// request after declaring which adapter is building it. It cannot be stored: the borrow is
/// tied to the caller's scope.
pub struct CredentialMaterial<'a> {
    secret: &'a apiwall_core::SecretBytes,
    scheme: AuthScheme,
    adapter_key: &'static str,
}

impl<'a> CredentialMaterial<'a> {
    pub fn new(
        secret: &'a apiwall_core::SecretBytes,
        scheme: AuthScheme,
        adapter_key: &'static str,
    ) -> Self {
        CredentialMaterial {
            secret,
            scheme,
            adapter_key,
        }
    }

    /// Apply the credential to a request. The adapter key must match the adapter that created
    /// this material, which makes sending credential X to provider Y a runtime error rather
    /// than a silent leak.
    pub fn apply(
        &self,
        adapter_key: &str,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, CapabilityResult<()>> {
        if adapter_key != self.adapter_key {
            return Err(CapabilityResult::Failed {
                class: ErrorClass::PolicyBlocked,
                retryable: false,
                http_status: None,
            });
        }
        match self.scheme {
            AuthScheme::Bearer => Ok(self.secret.expose_str(|s| builder.bearer_auth(s)).ok_or(
                CapabilityResult::Failed {
                    class: ErrorClass::BadRequest,
                    retryable: false,
                    http_status: None,
                },
            )?),
            AuthScheme::Header(name) => Ok(self
                .secret
                .expose_str(|s| builder.header(name, s))
                .ok_or(CapabilityResult::Failed {
                    class: ErrorClass::BadRequest,
                    retryable: false,
                    http_status: None,
                })?),
            AuthScheme::CustomHeader(ref name) => Ok(self
                .secret
                .expose_str(|s| builder.header(name.as_str(), s))
                .ok_or(CapabilityResult::Failed {
                    class: ErrorClass::BadRequest,
                    retryable: false,
                    http_status: None,
                })?),
            AuthScheme::BasicSplit => {
                let parts = self
                    .secret
                    .expose_str(|s| {
                        s.split_once(':')
                            .map(|(u, p)| (u.to_string(), p.to_string()))
                    })
                    .flatten();
                match parts {
                    Some((user, pass)) => Ok(builder.basic_auth(user, Some(pass))),
                    None => Err(CapabilityResult::Failed {
                        class: ErrorClass::BadRequest,
                        retryable: false,
                        http_status: None,
                    }),
                }
            }
        }
    }
}

#[async_trait::async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn key(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    fn auth_scheme(&self) -> AuthScheme;
    /// Hosts this adapter is permitted to talk to. Empty means "derive from the configured base
    /// URL", which only a user-defined profile may do.
    fn allowed_hosts(&self) -> &'static [&'static str];
    fn default_base_url(&self) -> &'static str;

    fn base_url(&self, cfg: &AdapterConfig) -> String {
        cfg.base_url
            .clone()
            .unwrap_or_else(|| self.default_base_url().to_string())
    }

    /// Reachability with no credential attached.
    async fn check_connectivity(
        &self,
        _ctx: &AdapterCtx,
        _cfg: &AdapterConfig,
    ) -> CapabilityResult<ConnectivityInfo> {
        CapabilityResult::NotExposed
    }

    /// The one method every adapter must implement.
    async fn validate_credential(
        &self,
        ctx: &AdapterCtx,
        cred: &CredentialMaterial<'_>,
        cfg: &AdapterConfig,
    ) -> CapabilityResult<ValidationInfo>;

    async fn account_identity(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
    ) -> CapabilityResult<AccountIdentity> {
        CapabilityResult::NotExposed
    }

    async fn usage(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
        _window_start: i64,
        _window_end: i64,
    ) -> CapabilityResult<Vec<UsageReport>> {
        CapabilityResult::NotExposed
    }

    async fn quota(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
    ) -> CapabilityResult<QuotaReport> {
        CapabilityResult::NotExposed
    }

    /// A dedicated rate-limit endpoint, for providers that expose one (GitHub does). Most
    /// adapters only see limits in response headers.
    async fn rate_limits(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
    ) -> CapabilityResult<RateLimitInfo> {
        CapabilityResult::NotExposed
    }

    fn rate_limits_from_headers(
        &self,
        _headers: &reqwest::header::HeaderMap,
    ) -> Option<RateLimitInfo> {
        None
    }

    async fn billing(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
        _window_start: i64,
        _window_end: i64,
    ) -> CapabilityResult<BillingReport> {
        CapabilityResult::NotExposed
    }

    async fn models(
        &self,
        _ctx: &AdapterCtx,
        _cred: &CredentialMaterial<'_>,
        _cfg: &AdapterConfig,
    ) -> CapabilityResult<Vec<ModelInfo>> {
        CapabilityResult::NotExposed
    }
}

/// Gate an HTTP status into the three-state model. `None` means "carry on, the call succeeded".
///
/// Every adapter uses this so that 401, 403, 429, and 5xx are handled identically: 403 becomes
/// `NeedsPermission` (a different remedy from a failure), 401 becomes an explicit
/// `Unauthorized` failure, and 429 becomes a retryable `RateLimited`.
pub fn http_gate<T>(status: u16, capability: &'static str) -> Option<CapabilityResult<T>> {
    if (200..300).contains(&status) {
        return None;
    }
    let class = ErrorClass::from_http(status);
    Some(match status {
        403 => CapabilityResult::NeedsPermission {
            scope_hint: Some(format!(
                "the credential needs permission to read {capability}"
            )),
        },
        401 => CapabilityResult::Failed {
            class: ErrorClass::Unauthorized,
            retryable: false,
            http_status: Some(status),
        },
        _ => CapabilityResult::Failed {
            class,
            retryable: class.is_retryable() || status == 429,
            http_status: Some(status),
        },
    })
}

/// Classify a transport error without ever reading its message into a user-facing string.
pub fn net_error(e: &reqwest::Error) -> ErrorClass {
    if e.is_timeout() {
        return ErrorClass::Timeout;
    }
    if e.is_decode() {
        return ErrorClass::MalformedResponse;
    }
    // TLS failures surface as connect errors; the source chain is the only signal available,
    // and it is inspected only to pick a class, never to build a message.
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = source {
        let text = s.to_string().to_lowercase();
        if text.contains("certificate") || text.contains("tls") || text.contains("handshake") {
            return ErrorClass::Tls;
        }
        if text.contains("dns") || text.contains("resolve") {
            return ErrorClass::Dns;
        }
        source = s.source();
    }
    ErrorClass::Connection
}
