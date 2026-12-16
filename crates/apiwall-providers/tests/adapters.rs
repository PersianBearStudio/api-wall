//! Adapter behaviour against a local mock server.
//!
//! CI never calls a live provider. The mock proves the parts we control: authorization header
//! construction, the 200/401/403/429 classification, redirect refusal, body handling, and the
//! network policy gate.

use apiwall_core::{ErrorClass, SecretBytes};
use apiwall_providers::adapters::cloudflare::Cloudflare;
use apiwall_providers::adapters::deepseek::DeepSeek;
use apiwall_providers::adapters::github::GitHub;
use apiwall_providers::adapters::nvidia::Nvidia;
use apiwall_providers::adapters::openai::OpenAi;
use apiwall_providers::{
    AdapterConfig, AdapterCtx, CapabilityResult, CredentialMaterial, NetworkPolicy, ProviderAdapter,
};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Mock {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

async fn mock(responses: Vec<String>) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        for body in responses {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Mock { port, requests }
}

fn permissive_config(port: u16) -> AdapterConfig {
    AdapterConfig {
        base_url: Some(format!("http://localhost:{port}")),
        policy: NetworkPolicy {
            allow_private_network: true,
            allow_insecure_http: true,
        },
        ..AdapterConfig::default()
    }
}

fn strict_config(port: u16) -> AdapterConfig {
    AdapterConfig {
        base_url: Some(format!("http://localhost:{port}")),
        policy: NetworkPolicy::default(),
        ..AdapterConfig::default()
    }
}

fn ctx(cfg: &AdapterConfig) -> AdapterCtx {
    AdapterCtx::new(cfg, apiwall_core::now_millis(), false).unwrap()
}

fn cred() -> SecretBytes {
    SecretBytes::from("test-credential-value")
}

#[tokio::test]
async fn openai_accepts_a_valid_key_and_sends_a_bearer_token() {
    let server = mock(vec![response(
        "200 OK",
        r#"{"data":[{"id":"gpt-4o"},{"id":"o3"}]}"#,
    )])
    .await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, OpenAi.auth_scheme(), "openai");

    let result = OpenAi.validate_credential(&ctx, &material, &cfg).await;
    match result {
        CapabilityResult::Value(info) => assert!(info.detail.contains("2 models")),
        other => panic!("expected success, got {other:?}"),
    }
    let recorded = server.requests.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].starts_with("GET /v1/models"));
    assert!(recorded[0]
        .to_lowercase()
        .contains("authorization: bearer test-credential-value"));
}

#[tokio::test]
async fn unauthorized_is_reported_as_invalid_rather_than_a_transport_error() {
    let server = mock(vec![response("401 Unauthorized", r#"{"error":"bad key"}"#)]).await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, OpenAi.auth_scheme(), "openai");

    match OpenAi.validate_credential(&ctx, &material, &cfg).await {
        CapabilityResult::Failed {
            class,
            retryable,
            http_status,
        } => {
            assert_eq!(class, ErrorClass::Unauthorized);
            assert!(!retryable);
            assert_eq!(http_status, Some(401));
        }
        other => panic!("expected an unauthorized failure, got {other:?}"),
    }
}

#[tokio::test]
async fn forbidden_is_reported_as_missing_permission_not_as_a_failure() {
    let server = mock(vec![response("403 Forbidden", r#"{"message":"no scope"}"#)]).await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, GitHub.auth_scheme(), "github");
    let cfg = AdapterConfig {
        base_url: Some(format!("http://localhost:{}", server.port)),
        policy: cfg.policy,
        ..AdapterConfig::default()
    };

    match GitHub.validate_credential(&ctx, &material, &cfg).await {
        CapabilityResult::NeedsPermission { scope_hint } => assert!(scope_hint.is_some()),
        other => panic!("403 must produce NeedsPermission, got {other:?}"),
    }
}

#[tokio::test]
async fn rate_limiting_is_retryable() {
    let server = mock(vec![response("429 Too Many Requests", "{}")]).await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, DeepSeek.auth_scheme(), "deepseek");

    match DeepSeek.validate_credential(&ctx, &material, &cfg).await {
        CapabilityResult::Failed {
            class, retryable, ..
        } => {
            assert_eq!(class, ErrorClass::RateLimited);
            assert!(retryable);
        }
        other => panic!("expected a retryable rate limit, got {other:?}"),
    }
}

#[tokio::test]
async fn redirects_are_never_followed() {
    let server = mock(vec![
        redirect("http://evil.example/steal"),
        response("200 OK", "{}"),
    ])
    .await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, OpenAi.auth_scheme(), "openai");

    let result = OpenAi.validate_credential(&ctx, &material, &cfg).await;
    assert!(
        !result.is_value(),
        "a redirect must not be treated as success"
    );
    let recorded = server.requests.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        1,
        "exactly one request: the redirect was not followed"
    );
}

#[tokio::test]
async fn a_strict_policy_blocks_a_private_target_before_any_request() {
    let server = mock(vec![response("200 OK", "{}")]).await;
    let cfg = strict_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, OpenAi.auth_scheme(), "openai");

    let result = OpenAi.validate_credential(&ctx, &material, &cfg).await;
    match result {
        CapabilityResult::Failed { class, .. } => assert_eq!(class, ErrorClass::PolicyBlocked),
        other => panic!("expected a policy block, got {other:?}"),
    }
    // The mock waited for a connection that must never arrive.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn github_reports_the_account_login() {
    let server = mock(vec![response("200 OK", r#"{"login":"octocat"}"#)]).await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, GitHub.auth_scheme(), "github");

    match GitHub.validate_credential(&ctx, &material, &cfg).await {
        CapabilityResult::Value(info) => {
            assert_eq!(info.account_identity.as_deref(), Some("octocat"));
        }
        other => panic!("expected the login, got {other:?}"),
    }
}

#[tokio::test]
async fn cloudflare_distinguishes_active_from_disabled_tokens() {
    let server = mock(vec![
        response("200 OK", r#"{"success":true,"result":{"status":"active"}}"#),
        response(
            "200 OK",
            r#"{"success":true,"result":{"status":"disabled"}}"#,
        ),
    ])
    .await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, Cloudflare.auth_scheme(), "cloudflare");

    assert!(Cloudflare
        .validate_credential(&ctx, &material, &cfg)
        .await
        .is_value());
    match Cloudflare.validate_credential(&ctx, &material, &cfg).await {
        CapabilityResult::Failed { class, .. } => assert_eq!(class, ErrorClass::Unauthorized),
        other => panic!("a disabled token must not be accepted, got {other:?}"),
    }
}

#[tokio::test]
async fn nvidia_uses_its_own_models_path() {
    let server = mock(vec![response(
        "200 OK",
        r#"{"data":[{"id":"meta/llama-3.1-70b"}]}"#,
    )])
    .await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, Nvidia.auth_scheme(), "nvidia");
    assert!(Nvidia
        .validate_credential(&ctx, &material, &cfg)
        .await
        .is_value());
    assert!(server.requests.lock().unwrap()[0].starts_with("GET /v1/models"));
}

#[tokio::test]
async fn deepseek_validates_and_reports_a_balance() {
    let server = mock(vec![
        response("200 OK", r#"{"data":[{"id":"deepseek-chat"}]}"#),
        response(
            "200 OK",
            r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"12.50"}]}"#,
        ),
    ])
    .await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = cred();
    let material = CredentialMaterial::new(&secret, DeepSeek.auth_scheme(), "deepseek");

    assert!(DeepSeek
        .validate_credential(&ctx, &material, &cfg)
        .await
        .is_value());
    match DeepSeek.quota(&ctx, &material, &cfg).await {
        CapabilityResult::Value(q) => {
            assert_eq!(q.metric, "balance");
            assert_eq!(q.used, Some(12_500_000));
        }
        other => panic!("expected a balance, got {other:?}"),
    }
}

#[tokio::test]
async fn capability_results_never_carry_a_secret() {
    let server = mock(vec![response("401 Unauthorized", r#"{"error":"bad key"}"#)]).await;
    let cfg = permissive_config(server.port);
    let ctx = ctx(&cfg);
    let secret = SecretBytes::from("super-secret-token-value-that-must-not-leak");
    let material = CredentialMaterial::new(&secret, OpenAi.auth_scheme(), "openai");
    let result = OpenAi.validate_credential(&ctx, &material, &cfg).await;
    let rendered = format!("{result:?}");
    assert!(!rendered.contains("super-secret-token-value"));
    assert!(!rendered.contains("test-credential-value"));
}
