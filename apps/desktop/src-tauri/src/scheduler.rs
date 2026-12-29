//! Background validation loop.
//!
//! The scheduler is opt-in, runs only while a vault is open and unlocked, and never sends a
//! request in offline mode. It wakes immediately when the interface changes something relevant
//! (unlock, lock, settings, credentials, manual validation) and otherwise polls at a slow
//! cadence, so an idle vault costs almost nothing.

use crate::AppState;
use apiwall_core::ApiWallError;
use serde::Serialize;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Notify;

const ACTIVE_POLL: Duration = Duration::from_secs(30);
const IDLE_POLL: Duration = Duration::from_secs(300);

/// Managed wake handle. `notify_one` stores a permit when nobody is waiting, so a wake that
/// arrives during a validation pass is not lost.
pub struct Scheduler {
    wake: Notify,
}

impl Scheduler {
    pub fn new() -> Self {
        Scheduler {
            wake: Notify::new(),
        }
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    async fn wait(&self) {
        self.wake.notified().await;
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Serialize)]
struct ValidationUpdated {
    id: String,
    status: String,
}

/// Wake the loop after a command that changes what or when something is due.
pub fn wake(handle: &AppHandle) {
    if let Some(scheduler) = handle.try_state::<Scheduler>() {
        scheduler.wake();
    }
}

pub async fn run(handle: AppHandle) {
    loop {
        let delay = next_delay(&handle);
        {
            let scheduler = handle.state::<Scheduler>();
            tokio::select! {
                _ = scheduler.wait() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
        run_due(&handle).await;
    }
}

fn next_delay(handle: &AppHandle) -> Duration {
    let active = handle
        .try_state::<AppState>()
        .and_then(|state| state.get().ok())
        .map(|app| {
            let settings = app.settings();
            app.is_unlocked() && settings.scheduler_enabled && !settings.offline_mode
        })
        .unwrap_or(false);
    if active {
        ACTIVE_POLL
    } else {
        IDLE_POLL
    }
}

async fn run_due(handle: &AppHandle) {
    let Some(state) = handle.try_state::<AppState>() else {
        return;
    };
    let Ok(app) = state.get() else {
        return;
    };
    if !app.is_unlocked() {
        return;
    }
    let settings = app.settings();
    if !settings.scheduler_enabled || settings.offline_mode {
        return;
    }
    let due = match app.due_credentials(apiwall_core::now_millis()) {
        Ok(due) => due,
        Err(e) => {
            tracing::warn!(error = %e, "scheduler could not list due credentials");
            return;
        }
    };
    for id in due {
        if !app.is_unlocked() {
            break;
        }
        let current = app.settings();
        if !current.scheduler_enabled || current.offline_mode {
            break;
        }
        match app.validate_credential_scheduled(&id).await {
            Ok(outcome) => {
                tracing::info!(
                    credential = %id,
                    status = %outcome.status,
                    "scheduled validation finished"
                );
                let _ = handle.emit(
                    "apiwall:validation-updated",
                    ValidationUpdated {
                        id: id.clone(),
                        status: outcome.status,
                    },
                );
            }
            Err(ApiWallError::VaultLocked) | Err(ApiWallError::Disabled) => break,
            Err(e) => {
                tracing::warn!(credential = %id, error = %e, "scheduled validation failed");
            }
        }
    }
}
