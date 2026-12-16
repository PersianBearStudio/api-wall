//! Master password policy.
//!
//! This is a UX guard rail, not a security control: an attacker holding the vault file runs
//! Argon2id against whatever password the user chose, and no amount of client-side policy
//! changes that. Its purpose is to stop the user from choosing something that will be guessed
//! in minutes, and to say so honestly in the interface.

use apiwall_core::{ApiWallError, Result};

/// Common passwords and obvious patterns. Deliberately short: a long list would be security
/// theatre, and this is only a backstop for the worst choices.
const DENYLIST: [&str; 24] = [
    "password",
    "password1",
    "password123",
    "passw0rd",
    "123456789012",
    "1234567890",
    "qwertyuiop",
    "qwerty123456",
    "letmein12345",
    "admin123456",
    "welcome12345",
    "iloveyou1234",
    "correcthorsebatterystaple",
    "trustno1",
    "shadow123456",
    "monkey123456",
    "dragon123456",
    "baseball1234",
    "sunshine1234",
    "princess1234",
    "football1234",
    "abc123456789",
    "aaaaaaaaaaaa",
    "000000000000",
];

/// Minimum accepted length. Twelve is the lowest value where a randomly chosen passphrase is
/// comfortably outside online-cracking reach while staying typeable.
pub const MIN_LEN: usize = 12;
pub const RECOMMENDED_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    TooWeak,
    Weak,
    Acceptable,
    Strong,
}

/// Score a password for the interface. Never used to reject beyond `check`.
pub fn score(password: &str) -> Strength {
    let len = password.chars().count();
    let classes = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    let unique = {
        let mut chars: Vec<char> = password.chars().collect();
        chars.sort_unstable();
        chars.dedup();
        chars.len()
    };

    if len < MIN_LEN || DENYLIST.contains(&password.to_lowercase().as_str()) {
        return Strength::Weak;
    }
    if unique < len / 2 {
        return Strength::Weak;
    }
    if len >= 20 || (len >= RECOMMENDED_LEN && classes >= 3) {
        Strength::Strong
    } else if len >= MIN_LEN && classes >= 2 {
        Strength::Acceptable
    } else {
        Strength::Weak
    }
}

pub fn check(password: &str) -> Result<()> {
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(ApiWallError::invalid_input(format!(
            "the master password must be at least {MIN_LEN} characters"
        )));
    }
    if DENYLIST.contains(&password.to_lowercase().as_str()) {
        return Err(ApiWallError::invalid_input(
            "that password is among the most commonly used and would be guessed quickly",
        ));
    }
    if score(password) == Strength::Weak {
        return Err(ApiWallError::invalid_input(
            "that password is too repetitive; use a longer passphrase",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_passwords_are_refused() {
        assert!(check("short").is_err());
    }

    #[test]
    fn common_passwords_are_refused() {
        assert!(check("password123").is_err());
        assert!(check("aaaaaaaaaaaa").is_err());
    }

    #[test]
    fn a_long_passphrase_is_accepted() {
        assert!(check("tram-saffron-lantern-quiet").is_ok());
        assert_eq!(score("tram-saffron-lantern-quiet"), Strength::Strong);
    }

    #[test]
    fn repetition_is_penalised() {
        assert_eq!(score("aaaaaaaaaaaaa"), Strength::Weak);
    }
}
