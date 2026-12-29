# API Wall — Provider Adapter Interface

## 1. The core design problem

"Provider does not expose this", "this credential lacks permission", and "the call failed" are three
different states and must render as three different things. A `Result<T, Error>` collapses them and
produces a UI that lies.

## 2. Capability model

```rust
enum Support { Supported, RequiresElevatedPermission, NotExposed, Unknown }

struct Capabilities {
    connectivity, credential_validation, account_identity,
    usage, quota, rate_limits, billing, models_catalog: Support,
}

enum CapabilityResult<T> {
    Value(T),
    NotExposed,
    NeedsPermission { scope_hint: Option<String> },
    Failed { class: ErrorClass, retryable: bool, http_status: Option<u16> },
}
```

## 3. Trait

Adapters implement `validate_credential` and declare `auth_scheme` and `allowed_hosts`. Every other
method defaults to `NotExposed`, so a new adapter is small and the capability matrix is honest by
construction.

```rust
#[async_trait]
trait ProviderAdapter: Send + Sync {
    fn key(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    fn auth_scheme(&self) -> AuthScheme;
    fn allowed_hosts(&self) -> &'static [&'static str];

    async fn check_connectivity(&self, ctx: &AdapterCtx) -> CapabilityResult<ConnectivityInfo>;
    async fn validate_credential(&self, ctx: &AdapterCtx, cred: &CredentialMaterial<'_>,
                                 cfg: &AdapterConfig) -> CapabilityResult<ValidationInfo>;
    async fn account_identity(...) -> CapabilityResult<AccountIdentity>;
    async fn usage(..., range: TimeRange) -> CapabilityResult<UsageReport>;
    async fn quota(...) -> CapabilityResult<QuotaReport>;
    fn rate_limits_from_headers(&self, h: &HeaderMap) -> Option<RateLimitInfo>;
    async fn billing(...) -> CapabilityResult<BillingReport>;
    async fn models(...) -> CapabilityResult<Vec<ModelInfo>>;
}
```

`CredentialMaterial` deliberately implements no `Debug`, `Display`, or `Serialize`, and can only be
applied to a request built by the adapter it was created for. It cannot be retained by an adapter.

## 4. Capability separation

| Capability | Question | Typical endpoint | Cost | Assumes |
|---|---|---|---|---|
| Connectivity | Can the host be reached and does TLS verify? | Bare request, no credential | Very low | Nothing about the key |
| Credential validation | Is the key accepted, and whose is it? | GitHub `GET /user`; Cloudflare `GET /user/tokens/verify`; OpenAI-family `GET /v1/models` | Low | Key present |
| Account identity | Which account, org, or tenant? | Usually folded into validation | Low | Same call |
| Usage | How much was consumed, when? | OpenAI organisation usage (admin), Cloudflare GraphQL Analytics | Medium | Often elevated scope |
| Quota | How much is allowed? | DeepSeek `GET /user/balance`, plan endpoints | Low to medium | Sometimes elevated |
| Rate limits | Live limits | Response headers, GitHub `GET /rate_limit` | Near free from headers | Call dependent |
| Billing | What did it cost? | OpenAI organisation costs, GitHub billing | Medium | Usually admin scope |

## 5. Capability matrix

Verified against official documentation; each adapter ships a `capability-matrix.md` recording the
documentation URL and the date consulted. Values below are what the shipped adapters **declare**;
`RequiresElevatedPermission` is reported at runtime when the credential lacks scope.

| Adapter | Validation | Identity | Usage | Quota | Rate limits | Billing |
|---|---|---|---|---|---|---|
| openai | Supported | NotExposed | RequiresElevatedPermission | NotExposed | Supported | RequiresElevatedPermission |
| deepseek | Supported | NotExposed | NotExposed | Supported | NotExposed | NotExposed |
| nvidia | Supported | NotExposed | NotExposed | NotExposed | Supported | NotExposed |
| github | Supported | Supported | RequiresElevatedPermission | NotExposed | Supported | RequiresElevatedPermission |
| cloudflare | Supported | Supported | NotExposed | NotExposed | Supported | NotExposed |
| generic | Supported | NotExposed | NotExposed | NotExposed | Supported | NotExposed |

The matrix above is what each shipped adapter *declares*. It was written against the providers'
documentation and must be re-verified whenever an adapter changes; `docs/providers/` records the
consultation date. Where an adapter declares `RequiresElevatedPermission` the runtime result is
`NeedsPermission` when the credential lacks scope, which is a different message from a failure.

## 6. Generic OpenAI-compatible profiles

A strictly validated declarative profile: base URL, auth scheme, validation path, and optional
docs URL. Profiles live encrypted inside one workspace and are managed from the **Providers**
page. No script, no plugin, no user code. Native third-party executable plugins are out of scope
for v1: loading arbitrary code into the process that holds the keys is not a boundary any sandbox
makes acceptable.

Save-time validation uses the same URL policy as request time (`ssrf::validate_url`): HTTPS,
hostname only, no userinfo/query/fragment, and standard ports unless the profile opts in. A profile
on localhost/LAN or plain HTTP carries explicit `allow_private_network` / `allow_insecure_http`
opt-ins stored with the profile; the opt-in is badged in the interface, audited on save, and is the
only policy a custom profile uses when validating — the renderer cannot widen it per call. Deleting
a profile is refused while any credential (including a soft-deleted one) still references it, and
backups carry profiles with their workspace so a restore keeps custom credentials working.

## 7. Adapter testing contract

Every adapter ships fixture-driven tests covering success, 401, 403, 404, 429, 5xx, timeout,
malformed JSON, and a redirect attempt that must be refused. CI never calls a live provider API.
