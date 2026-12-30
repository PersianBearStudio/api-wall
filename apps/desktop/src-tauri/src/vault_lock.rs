//! Identify (and, only when safe, close) another process holding a vault's advisory lock.
//!
//! The lock file is created by the storage layer next to the vault database. On Linux the
//! holder is found by inspecting `/proc/*/fd` for a descriptor pointing at that exact lock
//! file. Only a process whose executable name or argv[0] identifies it as API Wall is ever
//! offered for closing; arguments are ignored so a path containing "apiwall" cannot mislead
//! the check. Any other holder is reported for the user to handle.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize)]
pub struct LockHolder {
    pub pid: i64,
    pub name: String,
    pub is_api_wall: bool,
}

fn lock_path(vault: &Path) -> PathBuf {
    let mut s = vault.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

/// Whether a process name, executable path, or argv[0] belongs to API Wall. Only the final
/// path component is considered, so a directory whose name happens to contain "apiwall" cannot
/// make an unrelated executable look like API Wall.
pub fn is_api_wall_process_text(text: &str) -> bool {
    let name = Path::new(text)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(text);
    let lower = name.to_ascii_lowercase();
    lower.contains("apiwall") || lower.contains("api-wall") || lower.contains("api wall")
}

#[cfg(target_os = "linux")]
pub fn find_holder(vault: &Path) -> Option<LockHolder> {
    use std::fs;

    let lock = lock_path(vault);
    let lock_abs = fs::canonicalize(&lock).unwrap_or_else(|_| lock.clone());
    let self_pid = std::process::id();
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i64>().ok())
        else {
            continue;
        };
        if pid <= 0 || pid as u32 == self_pid {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let mut holds = false;
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if target == lock || target == lock_abs {
                holds = true;
                break;
            }
            if target
                .canonicalize()
                .map(|canonical| canonical == lock_abs)
                .unwrap_or(false)
            {
                holds = true;
                break;
            }
        }
        if !holds {
            continue;
        }
        let comm = fs::read_to_string(entry.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let exe = fs::read_link(entry.path().join("exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let argv0 = fs::read(entry.path().join("cmdline"))
            .ok()
            .and_then(|bytes| {
                bytes
                    .split(|b| *b == 0)
                    .next()
                    .map(|part| String::from_utf8_lossy(part).to_string())
            })
            .unwrap_or_default();
        // Only the process identity counts, never its arguments: a lock path or a script argument
        // containing "apiwall" must not make an unrelated program look like API Wall.
        let is_api_wall = is_api_wall_process_text(&comm)
            || is_api_wall_process_text(&exe)
            || is_api_wall_process_text(&argv0);
        let name = if !comm.is_empty() {
            comm
        } else if !exe.is_empty() {
            exe
        } else if !argv0.is_empty() {
            argv0
        } else {
            format!("pid {pid}")
        };
        return Some(LockHolder {
            pid,
            name,
            is_api_wall,
        });
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn find_holder(_vault: &Path) -> Option<LockHolder> {
    None
}

/// Send SIGTERM to the blocking process, only after re-checking that it is still the same
/// holder and that it really is another API Wall process.
pub fn close_holder(vault: &Path, pid: i64) -> Result<(), String> {
    if pid <= 0 || pid == std::process::id() as i64 {
        return Err("refusing to close the current process".into());
    }
    let Some(holder) = find_holder(vault) else {
        return Err("the blocking process is no longer running".into());
    };
    if holder.pid != pid {
        return Err("the blocking process changed".into());
    }
    if !holder.is_api_wall {
        return Err("only another API Wall process can be closed from here".into());
    }
    terminate(pid)
}

#[cfg(target_os = "linux")]
fn terminate(pid: i64) -> Result<(), String> {
    // SAFETY: kill takes a plain pid and a signal number; no memory is shared.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc == 0 {
        Ok(())
    } else {
        Err("could not signal the blocking process".into())
    }
}

#[cfg(not(target_os = "linux"))]
fn terminate(_pid: i64) -> Result<(), String> {
    Err("closing another process is not supported on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_path_is_next_to_the_vault() {
        let vault = Path::new("/home/sajad/Documents/apiwall.vault.db");
        assert_eq!(
            lock_path(vault),
            PathBuf::from("/home/sajad/Documents/apiwall.vault.db.lock")
        );
    }

    #[test]
    fn api_wall_process_names_are_recognised() {
        for name in [
            "apiwall-desktop",
            "/usr/bin/apiwall-desktop",
            "/opt/API Wall/apiwall-desktop",
            "api-wall",
            "API Wall",
        ] {
            assert!(is_api_wall_process_text(name), "{name}");
        }
        for name in [
            "firefox",
            "/usr/bin/gedit",
            "python3",
            "bash",
            "/home/sajad/apiwall-tools/helper",
        ] {
            assert!(!is_api_wall_process_text(name), "{name}");
        }
    }

    #[test]
    fn closing_the_current_process_is_refused() {
        let pid = std::process::id() as i64;
        assert!(close_holder(Path::new("/nonexistent/vault.db"), pid).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_lock_file_has_no_holder() {
        let dir = std::env::temp_dir().join(format!("apiwall-lock-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(find_holder(&dir.join("vault.db")).is_none());
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(target_os = "linux")]
    fn wait_for_holder(vault: &Path) -> Option<LockHolder> {
        for _ in 0..60 {
            if let Some(holder) = find_holder(vault) {
                return Some(holder);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        None
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_non_api_wall_holder_is_found_and_never_closed() {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("apiwall-lock-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("vault.db");
        let lock = lock_path(&vault);
        std::fs::write(&lock, b"").unwrap();
        let Ok(mut child) = Command::new("flock")
            .arg("-x")
            .arg(&lock)
            .arg("-c")
            .arg("sleep 10")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let holder = wait_for_holder(&vault).expect("the flock process should hold the lock");
        assert!(!holder.is_api_wall);
        let err = close_holder(&vault, holder.pid).unwrap_err();
        assert!(err.contains("only another API Wall process"));
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn another_api_wall_process_can_be_closed() {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("apiwall-lock-self-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("vault.db");
        let lock = lock_path(&vault);
        std::fs::write(&lock, b"").unwrap();
        let script = r#"exec 9>"$1"; flock -n 9 || exit 1; exec -a apiwall-desktop sleep 10"#;
        let Ok(mut child) = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("_")
            .arg(&lock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let Some(holder) = wait_for_holder(&vault) else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        assert!(
            holder.is_api_wall,
            "argv[0] identifies API Wall: {holder:?}"
        );
        close_holder(&vault, holder.pid).expect("the API Wall holder should be signalled");
        let mut gone = false;
        for _ in 0..60 {
            if find_holder(&vault).is_none() {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(gone, "the lock should be released after the holder exits");
    }
}
