//! Wall-clock helpers. Timestamps are stored as milliseconds since the Unix epoch.
//!
//! Integers rather than floating point, and never a locale-dependent calendar: presentation is a
//! frontend concern (`Intl.DateTimeFormat` renders the Jalali calendar for `fa-IR` natively).

use std::time::{SystemTime, UNIX_EPOCH};

pub const DAY_MS: i64 = 86_400_000;

/// Current time in milliseconds since the epoch. Saturates at 0 before the epoch rather than
/// panicking, because a clock misconfiguration must not take the vault offline.
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn ms_from_days(days: i64) -> i64 {
    days.saturating_mul(DAY_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_sane() {
        // Later than 2020-01-01 and earlier than 2100, i.e. the clock is not obviously broken.
        let now = now_millis();
        assert!(now > 1_577_836_800_000);
        assert!(now < 4_102_444_800_000);
    }
}
