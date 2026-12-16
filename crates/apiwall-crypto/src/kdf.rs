//! Password-based key derivation (Argon2id) and the parameter record.

use crate::error::CryptoError;
use crate::keys::Key;
use crate::random;
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const SALT_LEN: usize = 32;
pub const ALGORITHM: &str = "argon2id";

/// Argon2id parameters, stored with the vault so they can be raised later without breaking
/// existing vaults (see ADR-0005 and the vault format document).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    /// Memory cost in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    #[serde(with = "salt_hex")]
    pub salt: [u8; SALT_LEN],
}

mod salt_hex {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; SALT_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; SALT_LEN], D::Error> {
        let raw = String::deserialize(d)?;
        let bytes = hex::decode(&raw).map_err(serde::de::Error::custom)?;
        let arr: [u8; SALT_LEN] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("salt must be 32 bytes"))?;
        Ok(arr)
    }
}

impl KdfParams {
    /// Production parameters: RFC 9106 second recommended option (64 MiB, t=3, p=4).
    ///
    /// Rationale for 64 MiB rather than 2 GiB: the desktop target must unlock in well under a
    /// second on a 2018-class laptop, and a vault that is painful to open gets abandoned. The
    /// parameters are stored per vault, so raising them later is a re-wrap, not a migration.
    pub fn strong() -> Result<Self, CryptoError> {
        Ok(KdfParams {
            algorithm: ALGORITHM.to_string(),
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
            salt: random::bytes32()?,
        })
    }

    /// Deliberately weak parameters for tests only.
    ///
    /// Tests exercise key derivation on every run; at production cost the suite would take
    /// minutes. Nothing outside `#[cfg(test)]` or a test helper may call this.
    pub fn fast_for_tests() -> Self {
        KdfParams {
            algorithm: ALGORITHM.to_string(),
            m_cost: 512,
            t_cost: 1,
            p_cost: 1,
            salt: [0x5a; SALT_LEN],
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.algorithm != ALGORITHM {
            return Err(CryptoError::Params("unsupported KDF algorithm"));
        }
        if self.m_cost < 8 {
            return Err(CryptoError::Params("KDF memory cost too low"));
        }
        if self.t_cost == 0 || self.p_cost == 0 {
            return Err(CryptoError::Params("KDF iteration or parallelism is zero"));
        }
        if self.p_cost > 64 {
            return Err(CryptoError::Params("KDF parallelism out of range"));
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("KdfParams is always serialisable")
    }

    pub fn from_json(s: &str) -> Result<Self, CryptoError> {
        let p: KdfParams =
            serde_json::from_str(s).map_err(|_| CryptoError::Params("malformed KDF parameters"))?;
        p.validate()?;
        Ok(p)
    }
}

/// Argon2id over the master password.
///
/// The output is the master key, which is never persisted. Note that this is not a stored
/// password hash: there is no verifier on disk other than an AEAD blob protected by the same
/// parameters, so an attacker with the file has nothing cheaper to attack than Argon2id itself.
pub fn derive_master_key(password: &[u8], params: &KdfParams) -> Result<Key, CryptoError> {
    params.validate()?;
    let a = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
            .map_err(|_| CryptoError::Params("invalid Argon2 parameters"))?,
    );
    let mut out = [0u8; 32];
    a.hash_password_into(password, &params.salt, &mut out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(Key::from_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn derivation_is_deterministic() {
        let p = KdfParams::fast_for_tests();
        let a = derive_master_key(b"correct horse", &p).unwrap();
        let b = derive_master_key(b"correct horse", &p).unwrap();
        assert!(a.ct_eq(&b));
    }

    #[test]
    fn password_change_changes_the_key() {
        let p = KdfParams::fast_for_tests();
        let a = derive_master_key(b"correct horse", &p).unwrap();
        let b = derive_master_key(b"correct horsf", &p).unwrap();
        assert!(!a.ct_eq(&b));
    }

    #[test]
    fn salt_change_changes_the_key() {
        let p = KdfParams::fast_for_tests();
        let mut q = p.clone();
        q.salt = [0x11; SALT_LEN];
        let a = derive_master_key(b"correct horse", &p).unwrap();
        let b = derive_master_key(b"correct horse", &q).unwrap();
        assert!(!a.ct_eq(&b));
    }

    #[test]
    fn params_round_trip_through_json() {
        let p = KdfParams::strong().unwrap();
        let json = p.to_json();
        assert!(!json.contains("password"));
        assert_eq!(KdfParams::from_json(&json).unwrap(), p);
    }

    #[test]
    fn weak_parameters_are_rejected() {
        let mut p = KdfParams::fast_for_tests();
        p.m_cost = 1;
        assert!(p.validate().is_err());
        let mut p = KdfParams::fast_for_tests();
        p.algorithm = "pbkdf2".into();
        assert!(p.validate().is_err());
    }

    /// Establishes the production baseline on this machine. Not an assertion about speed on
    /// other hardware; it exists so that a parameter change that makes unlock painful is
    /// visible in the test output rather than only in the field.
    #[test]
    fn production_parameters_are_in_a_sane_band() {
        let p = KdfParams::strong().unwrap();
        let start = Instant::now();
        let _ = derive_master_key(b"benchmark password", &p).unwrap();
        let elapsed = start.elapsed();
        println!("argon2id strong params took {:?}", elapsed);
        assert!(
            elapsed.as_millis() < 5_000,
            "unlock would take longer than five seconds on this machine: {elapsed:?}"
        );
    }
}
