//! Import from `.env`, CSV, and JSON.
//!
//! Two rules: the file is read in Rust from a path (never through the renderer), and the buffer
//! is allocated once at its final size so no reallocation leaves a copy behind. What we cannot
//! do is honest to state: the page cache keeps a copy, the source file is still on disk, and
//! most allocators will not hand back a freed page. `zeroize` clears the buffer we own and
//! nothing else (ADR-0012).

use apiwall_core::{ApiWallError, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

pub const MAX_IMPORT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ImportedItem {
    pub label: String,
    pub fields: Vec<(String, String)>,
    pub provider_hint: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MaskedItem {
    pub label: String,
    pub provider_hint: Option<String>,
    pub fields: Vec<MaskedField>,
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MaskedField {
    pub name: String,
    /// Never the value. A length is enough to distinguish a truncated paste.
    pub masked: String,
    pub length: usize,
}

pub fn mask(items: &[ImportedItem]) -> Vec<MaskedItem> {
    items
        .iter()
        .map(|item| MaskedItem {
            label: item.label.clone(),
            provider_hint: item.provider_hint.clone(),
            fields: item
                .fields
                .iter()
                .map(|(name, value)| MaskedField {
                    name: name.clone(),
                    masked: "\u{2022}".repeat(8),
                    length: value.chars().count(),
                })
                .collect(),
            duplicate_of: None,
        })
        .collect()
}

fn read_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| ApiWallError::Import(format!("cannot read the import file: {e}").into()))?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(ApiWallError::Import(
            "the import file is larger than 16 MiB".into(),
        ));
    }
    if meta.is_dir() {
        return Err(ApiWallError::Import("that path is a directory".into()));
    }
    // Pre-sized so `read_exact` never reallocates.
    let mut buf = Zeroizing::new(vec![0u8; meta.len() as usize]);
    let mut file = File::open(path)
        .map_err(|e| ApiWallError::Import(format!("cannot open the import file: {e}").into()))?;
    file.read_exact(&mut buf)
        .map_err(|e| ApiWallError::Import(format!("cannot read the import file: {e}").into()))?;
    Ok(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    DotEnv,
    Csv,
    Json,
}

pub fn detect(path: &Path) -> Result<Format> {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("env") => Ok(Format::DotEnv),
        Some("csv") => Ok(Format::Csv),
        Some("json") => Ok(Format::Json),
        _ => {
            // Fall back on the file name for dotenv files, which frequently have no extension.
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if name == ".env" || name.starts_with(".env") {
                Ok(Format::DotEnv)
            } else {
                Err(ApiWallError::Import(
                    "unrecognised import format; use .env, .csv, or .json".into(),
                ))
            }
        }
    }
}

/// The provider an imported item may be stored under, using one rule for the whole application.
///
/// A hint is accepted when the provider registry knows it (an adapter or a recognised service).
/// Otherwise the local detector gets a chance to identify the service from the label and the
/// secret prefix; the secret never leaves the process. `None` means no service could be
/// identified: there is no silent default, and the import command stores such keys without a
/// provider rather than guessing one.
pub fn resolve_provider(item: &ImportedItem) -> Option<String> {
    if let Some(hint) = item
        .provider_hint
        .as_deref()
        .map(str::trim)
        .filter(|hint| !hint.is_empty())
    {
        if apiwall_providers::registry::adapter_for(hint, None).is_some()
            || apiwall_providers::services::find(hint).is_some()
        {
            return Some(hint.to_string());
        }
    }
    let secret = item.fields.iter().find_map(|(name, value)| {
        let lower = name.to_ascii_lowercase();
        (lower.contains("key")
            || lower.contains("token")
            || lower.contains("secret")
            || lower.contains("password"))
        .then_some(value.as_str())
    });
    apiwall_providers::detect::identify("", secret, Some(&item.label))
        .best()
        .map(|candidate| candidate.service_id.clone())
}

/// Guess a provider from a variable name such as `OPENAI_API_KEY`, then from the secret's
/// documented prefix when the name says nothing.
fn hint_for(label: &str, secret: Option<&str>) -> Option<String> {
    let lower = label.to_ascii_lowercase();
    for candidate in ["openai", "deepseek", "nvidia", "github", "cloudflare"] {
        if lower.contains(candidate) {
            return Some(candidate.to_string());
        }
    }
    apiwall_providers::detect::identify("", secret, Some(label))
        .best()
        .map(|candidate| candidate.service_id.clone())
}

pub fn parse(path: &Path) -> Result<Vec<ImportedItem>> {
    let format = detect(path)?;
    let buf = read_bounded(path)?;
    let text = std::str::from_utf8(&buf)
        .map_err(|_| ApiWallError::Import("the import file is not valid UTF-8".into()))?;
    match format {
        Format::DotEnv => Ok(parse_dotenv(text)),
        Format::Csv => parse_csv(text),
        Format::Json => parse_json(text),
    }
}

fn parse_dotenv(text: &str) -> Vec<ImportedItem> {
    let mut items = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim().trim_start_matches("export ").trim();
        if name.is_empty() {
            continue;
        }
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        if value.is_empty() {
            continue;
        }
        let hint = hint_for(name, Some(&value));
        items.push(ImportedItem {
            label: name.to_string(),
            fields: vec![("api_key".to_string(), value)],
            provider_hint: hint,
        });
    }
    items
}

fn parse_csv(text: &str) -> Result<Vec<ImportedItem>> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| ApiWallError::Import("the CSV file is empty".into()))?;
    let columns: Vec<String> = header
        .split(',')
        .map(|c| c.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    let name_idx = columns
        .iter()
        .position(|c| c == "name" || c == "label" || c == "title")
        .ok_or_else(|| {
            ApiWallError::Import("the CSV needs a name, label, or title column".into())
        })?;
    let value_idx = columns
        .iter()
        .position(|c| c == "key" || c == "value" || c == "secret" || c == "token" || c == "api_key")
        .ok_or_else(|| {
            ApiWallError::Import("the CSV needs a key, value, secret, or token column".into())
        })?;
    let mut out = Vec::new();
    for line in lines {
        let cells: Vec<&str> = line
            .split(',')
            .map(|c| c.trim().trim_matches('"'))
            .collect();
        if cells.len() <= name_idx.max(value_idx) {
            continue;
        }
        let label = cells[name_idx].to_string();
        let value = cells[value_idx].to_string();
        if label.is_empty() || value.is_empty() {
            continue;
        }
        let hint = hint_for(&label, Some(&value));
        out.push(ImportedItem {
            provider_hint: hint,
            label,
            fields: vec![("api_key".into(), value)],
        });
    }
    Ok(out)
}

fn parse_json(text: &str) -> Result<Vec<ImportedItem>> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| ApiWallError::Import("the JSON file is malformed".into()))?;
    let mut out = Vec::new();
    match value {
        serde_json::Value::Array(entries) => {
            for entry in entries {
                let label = entry
                    .get("name")
                    .or_else(|| entry.get("label"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("imported");
                let secret = entry
                    .get("key")
                    .or_else(|| entry.get("value"))
                    .or_else(|| entry.get("secret"))
                    .and_then(|v| v.as_str());
                if let Some(secret) = secret {
                    let hint = hint_for(label, Some(secret));
                    out.push(ImportedItem {
                        label: label.to_string(),
                        fields: vec![("api_key".into(), secret.to_string())],
                        provider_hint: hint,
                    });
                }
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(secret) = v.as_str() {
                    let hint = hint_for(&k, Some(secret));
                    out.push(ImportedItem {
                        provider_hint: hint,
                        label: k.clone(),
                        fields: vec![("api_key".into(), secret.to_string())],
                    });
                }
            }
        }
        _ => {
            return Err(ApiWallError::Import(
                "the JSON must be an object or an array of objects".into(),
            ))
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn write(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut f = File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        path
    }

    #[test]
    fn dotenv_is_parsed_and_hinted() {
        let dir = tempdir().unwrap();
        let path = write(
            dir.path(),
            ".env",
            "# comment\nexport OPENAI_API_KEY=\"sk-abc\"\nGITHUB_TOKEN=ghp_xyz\nEMPTY=\n",
        );
        let items = parse(&path).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].label, "OPENAI_API_KEY");
        assert_eq!(items[0].provider_hint.as_deref(), Some("openai"));
        assert_eq!(items[1].provider_hint.as_deref(), Some("github"));
    }

    #[test]
    fn csv_is_parsed() {
        let dir = tempdir().unwrap();
        let path = write(
            dir.path(),
            "keys.csv",
            "name,key\nprod openai,sk-1\nstaging,sk-2\n",
        );
        let items = parse(&path).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].label, "prod openai");
        assert_eq!(items[0].fields[0].1, "sk-1");
    }

    #[test]
    fn json_object_and_array_are_parsed() {
        let dir = tempdir().unwrap();
        let obj = write(dir.path(), "a.json", r#"{"OPENAI_KEY":"sk-1"}"#);
        assert_eq!(parse(&obj).unwrap().len(), 1);
        let arr = write(dir.path(), "b.json", r#"[{"name":"x","key":"k1"}]"#);
        assert_eq!(parse(&arr).unwrap().len(), 1);
    }

    #[test]
    fn masking_never_reveals_the_value() {
        let items = vec![ImportedItem {
            label: "key".into(),
            fields: vec![("api_key".into(), "sk-very-secret-value".into())],
            provider_hint: None,
        }];
        let masked = mask(&items);
        let rendered = serde_json::to_string(&masked).unwrap();
        assert!(!rendered.contains("sk-very-secret-value"));
        assert!(rendered.contains("length"));
    }

    fn item_with_hint(hint: Option<&str>) -> ImportedItem {
        ImportedItem {
            label: "prod-key".into(),
            fields: vec![("api_key".into(), "sk-value".into())],
            provider_hint: hint.map(str::to_string),
        }
    }

    #[test]
    fn a_known_hint_is_kept() {
        assert_eq!(
            resolve_provider(&item_with_hint(Some("deepseek"))),
            Some("deepseek".to_string())
        );
        assert_eq!(
            resolve_provider(&item_with_hint(Some("stripe"))),
            Some("stripe".to_string())
        );
    }

    #[test]
    fn a_secret_prefix_can_identify_an_item_without_a_hint() {
        let mut item = item_with_hint(None);
        item.label = "billing".into();
        item.fields = vec![("api_key".into(), "sk-ant-api03-xyz".into())];
        assert_eq!(resolve_provider(&item), Some("anthropic".to_string()));
    }

    #[test]
    fn an_unknown_hint_is_refused_instead_of_becoming_openai() {
        assert_eq!(resolve_provider(&item_with_hint(Some("nonesuch"))), None);
        assert_eq!(resolve_provider(&item_with_hint(Some("OPENAI "))), None);
        assert_eq!(resolve_provider(&item_with_hint(Some("custom:mine"))), None);
    }

    #[test]
    fn a_missing_or_empty_hint_is_refused() {
        assert_eq!(resolve_provider(&item_with_hint(None)), None);
        assert_eq!(resolve_provider(&item_with_hint(Some("   "))), None);
        assert_eq!(resolve_provider(&item_with_hint(Some(""))), None);
    }

    #[test]
    fn malformed_input_is_rejected_without_panicking() {
        let dir = tempdir().unwrap();
        let bad = write(dir.path(), "bad.json", "{not json");
        assert!(parse(&bad).is_err());
        let no_ext = write(dir.path(), "keys.txt", "x");
        assert!(parse(&no_ext).is_err());
    }
}
