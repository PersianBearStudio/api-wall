//! Structural guards.
//!
//! The "one key, one nonce, one message" argument depends on there being exactly one place
//! that touches the AEAD, and on TLS verification never being disabled. Both are cheaper to
//! assert mechanically than to review.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "target" || name == "node_modules" || name == ".git" || name == "dist" {
            continue;
        }
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
            out.push(path);
        }
    }
}

#[test]
fn the_aead_has_exactly_one_call_site() {
    // Built at runtime so this test does not match itself.
    let needle = ["Aes", "256", "Gcm"].concat();
    let mut files = Vec::new();
    collect_rs(&workspace_root(), &mut files);
    assert!(files.len() > 5, "source scan found suspiciously few files");

    let hits: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| {
            fs::read_to_string(p)
                .map(|s| s.contains(&needle))
                .unwrap_or(false)
        })
        .collect();

    assert_eq!(
        hits.len(),
        1,
        "the AEAD type must appear in exactly one file, found: {hits:?}"
    );
    assert!(
        hits[0].ends_with("aead.rs"),
        "unexpected AEAD call site: {:?}",
        hits[0]
    );
}

#[test]
fn tls_verification_is_never_disabled_by_flag() {
    let needle = ["danger_accept", "_invalid_certs"].concat();
    let mut files = Vec::new();
    collect_rs(&workspace_root(), &mut files);
    let offenders: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| {
            fs::read_to_string(p)
                .map(|s| s.contains(&needle))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "TLS verification must never be disabled: {offenders:?}"
    );
}
