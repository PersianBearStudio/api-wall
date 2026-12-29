//! `apiwall` — a command-line interface over the same service layer as the desktop app.
//!
//! It exists for three reasons: it makes the application usable and testable on a machine with
//! no display, it is the fastest way to verify a release end to end, and it is the reference
//! for what the desktop commands do.
//!
//! Secrets are only ever printed to the terminal by the explicit `reveal` subcommand, which
//! warns on stderr first. Everything else prints lengths and statuses.

use apiwall_app::{App, CredentialInput, CredentialUpdate, FieldInput, Settings};
use apiwall_core::ApiWallError;
use apiwall_crypto::kdf::KdfParams;
use apiwall_providers::NetworkPolicy;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> String {
    r#"apiwall — local-first API credential vault

USAGE:
  apiwall <vault.db> <command> [options]

COMMANDS
  init <password-env>                     create a vault (password read from the env var named)
  info                                    show vault information
  workspaces                              list workspaces
  workspace-add <name>                    create a workspace
  add <workspace-id> <provider> <label>   add a credential; secret read from APIWALL_SECRET
  list [query]                            list credentials
  show <credential-id>                    show one credential's metadata
  copy <credential-id> [field]            print a secret to stdout (warns first)
  update <credential-id>                  update label/description; secret from APIWALL_SECRET
  remove <credential-id> [--purge]        delete (or hard-delete) a credential
  validate <credential-id>                run the provider's validation check
  history <credential-id>                 show validation history
  audit [--verify|--checkpoint]           show the audit log
  providers                               list providers and their capabilities
  settings [--set key=value]              show or change settings
  backup <file> <passphrase-env>          write an encrypted backup
  restore <file> <vault.db> <passphrase-env> <password-env>
  import <file> [--apply]                 preview (default) or apply an import

Password resolution: a master password is read from the environment variable named on the
command line, or from APIWALL_PASSWORD. It is never taken as a bare argument, so it does not
appear in the process list.
"#
    .to_string()
}

fn env_value(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("environment variable {name} is not set"))
}

fn password_from(arg: Option<&str>) -> Result<String, String> {
    match arg {
        Some(name) => env_value(name),
        None => env_value("APIWALL_PASSWORD"),
    }
}

fn open(path: &PathBuf) -> Result<App, ApiWallError> {
    App::open(path)
}

fn print(err: &ApiWallError) -> ExitCode {
    eprintln!("error: {err}");
    ExitCode::FAILURE
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let path = PathBuf::from(&args[0]);
    let command = args.get(1).map(|s| s.as_str()).unwrap_or("info");
    let rest: Vec<&str> = args.iter().skip(2).map(|s| s.as_str()).collect();

    match run(&path, command, &rest).await {
        Ok(code) => code,
        Err(e) => print(&e),
    }
}

async fn run(path: &PathBuf, command: &str, args: &[&str]) -> Result<ExitCode, ApiWallError> {
    match command {
        "init" => {
            let password =
                password_from(args.first().copied()).map_err(ApiWallError::invalid_input)?;
            let app = App::create_with_params(path, &password, KdfParams::strong()?)?;
            println!("created {}", app.info()?.path);
            Ok(ExitCode::SUCCESS)
        }
        "restore" => {
            let backup = PathBuf::from(args.first().ok_or_else(|| {
                ApiWallError::invalid_input(
                    "usage: apiwall <vault> restore <file> <vault.db> <pass-env> <pw-env>",
                )
            })?);
            let target =
                PathBuf::from(args.get(1).ok_or_else(|| {
                    ApiWallError::invalid_input("a target vault path is required")
                })?);
            let pass = password_from(args.get(2).copied()).map_err(ApiWallError::invalid_input)?;
            let master =
                password_from(args.get(3).copied()).map_err(ApiWallError::invalid_input)?;
            let app = apiwall_app::backup_ops::restore(&backup, &target, &pass, &master)?;
            println!(
                "restored {} credentials into {}",
                app.info()?.credential_count,
                target.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            let app = open(path)?;
            let password = password_from(None).map_err(ApiWallError::invalid_input)?;
            app.unlock(&password)?;

            match command {
                "info" => {
                    println!("{}", serde_json::to_string_pretty(&app.info()?).unwrap());
                }
                "workspaces" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&app.list_workspaces()?).unwrap()
                    );
                }
                "workspace-add" => {
                    let name = args.first().copied().unwrap_or("New workspace");
                    let id = app.create_workspace(name, None)?;
                    println!("{id}");
                }
                "add" => {
                    let ws = args
                        .first()
                        .ok_or_else(|| ApiWallError::invalid_input("a workspace id is required"))?;
                    let provider = args.get(1).copied().unwrap_or("openai");
                    let label = args.get(2).copied().unwrap_or("imported key");
                    let secret =
                        env_value("APIWALL_SECRET").map_err(ApiWallError::invalid_input)?;
                    let id = app.create_credential(CredentialInput {
                        workspace_id: ws.to_string(),
                        provider_id: provider.to_string(),
                        kind: "api_key".into(),
                        label: label.to_string(),
                        description: None,
                        environment: None,
                        expires_at: None,
                        rotate_after_days: None,
                        requires_reauth: None,
                        fields: vec![FieldInput {
                            name: "api_key".into(),
                            value: secret,
                        }],
                        tags: vec![],
                    })?;
                    println!("{id}");
                }
                "list" => {
                    let query = args.first().copied();
                    let views = app.list_credentials(None, query)?;
                    for v in &views {
                        println!(
                            "{:<38} {:<14} {:<22} {:<20} {}",
                            v.id,
                            v.status,
                            v.provider_name,
                            v.label,
                            v.fields.join(",")
                        );
                    }
                    println!("{} credential(s)", views.len());
                }
                "show" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&app.get_credential(id)?).unwrap()
                    );
                }
                "copy" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    let field = args.get(1).copied().unwrap_or("api_key");
                    eprintln!("warning: printing a credential to stdout; it may be captured by your terminal or shell history");
                    let value =
                        app.with_secret(id, field, |b| String::from_utf8_lossy(b).to_string())?;
                    println!("{value}");
                }
                "update" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    let label = args.get(1).copied();
                    let secret = std::env::var("APIWALL_SECRET").ok();
                    app.update_credential(
                        id,
                        CredentialUpdate {
                            label: label.map(|s| s.to_string()),
                            description: None,
                            environment: None,
                            expires_at: None,
                            rotate_after_days: None,
                            requires_reauth: None,
                            tags: None,
                            auto_validate: None,
                            fields: secret
                                .map(|v| {
                                    vec![FieldInput {
                                        name: "api_key".into(),
                                        value: v,
                                    }]
                                })
                                .unwrap_or_default(),
                        },
                    )?;
                    println!("updated");
                }
                "remove" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    let purge = args.contains(&"--purge");
                    app.delete_credential(id, purge)?;
                    println!("{}", if purge { "purged" } else { "deleted" });
                }
                "validate" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    let outcome = app
                        .validate_credential(id, NetworkPolicy::default())
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&outcome).unwrap());
                }
                "history" => {
                    let id = args.first().ok_or_else(|| {
                        ApiWallError::invalid_input("a credential id is required")
                    })?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&app.validation_history(id, 20)?).unwrap()
                    );
                }
                "audit" => {
                    if args.contains(&"--verify") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&app.verify_audit()?).unwrap()
                        );
                    } else if args.contains(&"--checkpoint") {
                        println!("{}", app.export_audit_checkpoint()?);
                    } else {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&app.audit_log(100)?).unwrap()
                        );
                    }
                }
                "providers" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&app.list_providers()?).unwrap()
                    );
                }
                "settings" => {
                    if let Some(pair) = args
                        .iter()
                        .position(|a| *a == "--set")
                        .and_then(|i| args.get(i + 1))
                    {
                        let (key, value) = pair
                            .split_once('=')
                            .ok_or_else(|| ApiWallError::invalid_input("use --set key=value"))?;
                        let mut settings = app.settings();
                        match key {
                            "reveal_enabled" => settings.reveal_enabled = value == "true",
                            "reveal_window_seconds" => {
                                settings.reveal_window_seconds = value.parse().unwrap_or(300)
                            }
                            "require_reauth_on_copy" => {
                                settings.require_reauth_on_copy = value == "true"
                            }
                            "auto_lock_minutes" => {
                                settings.auto_lock_minutes = value.parse().unwrap_or(15)
                            }
                            "offline_mode" => settings.offline_mode = value == "true",
                            "expiry_warning_days" => {
                                settings.expiry_warning_days = value.parse().unwrap_or(14)
                            }
                            "language" => settings.language = value.to_string(),
                            "theme" => settings.theme = value.to_string(),
                            "scheduler_enabled" => settings.scheduler_enabled = value == "true",
                            "scheduler_interval_minutes" => {
                                settings.scheduler_interval_minutes = value.parse().unwrap_or(60)
                            }
                            _ => return Err(ApiWallError::invalid_input("unknown setting")),
                        }
                        let saved = app.update_settings(settings)?;
                        println!("{}", serde_json::to_string_pretty(&saved).unwrap());
                    } else {
                        println!("{}", serde_json::to_string_pretty(&app.settings()).unwrap());
                    }
                }
                "backup" => {
                    let file = PathBuf::from(args.first().ok_or_else(|| {
                        ApiWallError::invalid_input(
                            "usage: apiwall <vault> backup <file> [passphrase-env]",
                        )
                    })?);
                    let pass =
                        password_from(args.get(1).copied()).map_err(ApiWallError::invalid_input)?;
                    let summary = apiwall_app::backup_ops::create(&app, &file, &pass)?;
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                }
                "import" => {
                    let file = PathBuf::from(args.first().ok_or_else(|| {
                        ApiWallError::invalid_input(
                            "usage: apiwall <vault> import <file> [--apply]",
                        )
                    })?);
                    let items = apiwall_app::import::parse(&file)?;
                    if args.contains(&"--apply") {
                        let ws = app.list_workspaces()?[0].id.clone();
                        let mut imported = 0usize;
                        for item in &items {
                            let provider = item
                                .provider_hint
                                .clone()
                                .unwrap_or_else(|| "openai".into());
                            app.create_credential(CredentialInput {
                                workspace_id: ws.clone(),
                                provider_id: provider,
                                kind: "api_key".into(),
                                label: item.label.clone(),
                                description: None,
                                environment: Some("imported".into()),
                                expires_at: None,
                                rotate_after_days: None,
                                requires_reauth: None,
                                fields: item
                                    .fields
                                    .iter()
                                    .map(|(n, v)| FieldInput {
                                        name: n.clone(),
                                        value: v.clone(),
                                    })
                                    .collect(),
                                tags: vec![],
                            })?;
                            imported += 1;
                        }
                        println!("imported {imported} credential(s)");
                    } else {
                        let preview = apiwall_app::import::mask(&items);
                        println!("{}", serde_json::to_string_pretty(&preview).unwrap());
                        eprintln!("preview only; re-run with --apply to import");
                    }
                }
                other => {
                    eprintln!("unknown command: {other}");
                    println!("{}", usage());
                    return Ok(ExitCode::FAILURE);
                }
            }
            let _ = Settings::default();
            Ok(ExitCode::SUCCESS)
        }
    }
}
