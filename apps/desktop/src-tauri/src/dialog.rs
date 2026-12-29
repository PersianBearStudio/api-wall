//! Native file dialogs, exposed as two typed commands instead of the dialog plugin's JS API.
//!
//! Keeping the dialog on the Rust side keeps the default-deny capability surface unchanged and
//! lets the picker purpose choose the allowed filters. On mobile the platform returns content
//! URIs that the path-based commands cannot open, so the picker is a no-op there and the
//! interface keeps the typed-path field.

use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt, FilePath};

type CmdResult<T> = Result<T, String>;

/// Filters for each picker purpose. An unknown purpose is an error rather than an unfiltered
/// dialog.
pub fn filters_for(purpose: &str) -> Result<Vec<(&'static str, Vec<&'static str>)>, String> {
    match purpose {
        "vault" => Ok(vec![("API Wall vault", vec!["db"])]),
        "backup" => Ok(vec![
            ("API Wall backup", vec!["apiwallbackup"]),
            ("All files", vec!["*"]),
        ]),
        "import" => Ok(vec![
            ("Import files", vec!["env", "csv", "json"]),
            ("All files", vec!["*"]),
        ]),
        _ => Err(format!("unknown file picker purpose: {purpose}")),
    }
}

fn default_extension(purpose: &str) -> Option<&'static str> {
    match purpose {
        "vault" => Some(".db"),
        "backup" => Some(".apiwallbackup"),
        _ => None,
    }
}

fn path_from_picked(picked: FilePath) -> Result<String, String> {
    let path = picked
        .simplified()
        .into_path()
        .map_err(|_| "the selected location is not a local file path".to_string())?;
    Ok(path.to_string_lossy().to_string())
}

fn with_extension_if_missing(mut path: String, purpose: &str) -> String {
    if let Some(ext) = default_extension(purpose) {
        if !path.to_ascii_lowercase().ends_with(ext) {
            path.push_str(ext);
        }
    }
    path
}

#[tauri::command]
pub async fn pick_open_path(app: AppHandle, purpose: String) -> CmdResult<Option<String>> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Ok(None);
    }
    let filters = filters_for(&purpose)?;
    let mut builder = app.dialog().file();
    for (name, extensions) in filters {
        builder = builder.add_filter(name, &extensions);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    builder.pick_file(move |picked| {
        let _ = tx.send(picked);
    });
    let picked = rx
        .await
        .map_err(|_| "the file dialog closed unexpectedly".to_string())?;
    picked.map(path_from_picked).transpose()
}

#[tauri::command]
pub async fn pick_save_path(
    app: AppHandle,
    purpose: String,
    suggested_name: Option<String>,
) -> CmdResult<Option<String>> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Ok(None);
    }
    if purpose == "import" {
        return Err("import files are opened, not saved".to_string());
    }
    let filters = filters_for(&purpose)?;
    let mut builder = app.dialog().file();
    for (name, extensions) in filters {
        builder = builder.add_filter(name, &extensions);
    }
    if let Some(name) = suggested_name.filter(|n| !n.trim().is_empty()) {
        builder = builder.set_file_name(name.trim());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    builder.save_file(move |picked| {
        let _ = tx.send(picked);
    });
    let picked = rx
        .await
        .map_err(|_| "the file dialog closed unexpectedly".to_string())?;
    Ok(picked
        .map(path_from_picked)
        .transpose()?
        .map(|path| with_extension_if_missing(path, &purpose)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_map_to_filters_and_reject_unknown() {
        let vault = filters_for("vault").unwrap();
        assert!(vault.iter().any(|(_, exts)| exts.contains(&"db")));
        assert!(vault.iter().all(|(_, exts)| !exts.contains(&"*")));

        let backup = filters_for("backup").unwrap();
        assert!(backup[0].1.contains(&"apiwallbackup"));
        assert!(backup.iter().any(|(_, exts)| exts.contains(&"*")));

        let import = filters_for("import").unwrap();
        assert!(import[0].1.contains(&"env"));
        assert!(import[0].1.contains(&"csv"));
        assert!(import[0].1.contains(&"json"));

        assert!(filters_for("other").is_err());
    }

    #[test]
    fn save_paths_get_their_default_extension_once() {
        assert_eq!(
            with_extension_if_missing("/tmp/a".into(), "backup"),
            "/tmp/a.apiwallbackup"
        );
        assert_eq!(
            with_extension_if_missing("/tmp/a.apiwallbackup".into(), "backup"),
            "/tmp/a.apiwallbackup"
        );
        assert_eq!(
            with_extension_if_missing("/tmp/a.DB".into(), "vault"),
            "/tmp/a.DB"
        );
        assert_eq!(
            with_extension_if_missing("/tmp/a".into(), "vault"),
            "/tmp/a.db"
        );
        assert_eq!(
            with_extension_if_missing("/tmp/a.txt".into(), "import"),
            "/tmp/a.txt"
        );
    }
}
