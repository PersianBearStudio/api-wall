//! Key material container.

use crate::error::CryptoError;
use crate::memlock;
use crate::random;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// A 256-bit symmetric key.
///
/// The bytes live in a heap allocation so their address is stable, which is what makes
/// best-effort `mlock` meaningful. `Key` implements no `Debug`, `Display`, `Serialize`,
/// `Deserialize`, or `Clone`; duplication is explicit and greppable.
pub struct Key {
    bytes: Box<[u8; 32]>,
    locked: bool,
}

impl Key {
    pub fn random() -> Result<Self, CryptoError> {
        let bytes = Box::new(random::bytes32()?);
        let locked = memlock::try_lock(&bytes[..]);
        Ok(Key { bytes, locked })
    }

    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let boxed = Box::new(bytes);
        bytes.zeroize();
        let locked = memlock::try_lock(&boxed[..]);
        Key {
            bytes: boxed,
            locked,
        }
    }

    pub fn expose<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> R {
        f(&self.bytes)
    }

    /// Crate-internal view for HKDF and AEAD call sites. Not public: exposing a `&[u8]`
    /// publicly would make it trivial to retain a borrow beyond a scoped closure.
    pub(crate) fn slice(&self) -> &[u8] {
        &self.bytes[..]
    }

    /// Explicit, auditable duplication. Every call site is a place to ask "why does this key
    /// need to exist twice".
    pub fn duplicate(&self) -> Self {
        Key::from_bytes(*self.bytes)
    }

    pub fn is_memory_locked(&self) -> bool {
        self.locked
    }

    pub fn ct_eq(&self, other: &Key) -> bool {
        self.slice().ct_eq(other.slice()).into()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.locked {
            memlock::try_unlock(&self.bytes[..]);
        }
        self.bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_random_and_comparable() {
        let a = Key::random().unwrap();
        let b = Key::random().unwrap();
        assert!(!a.ct_eq(&b));
        assert!(a.ct_eq(&a.duplicate()));
    }

    #[test]
    fn keys_never_render_their_bytes() {
        let k = Key::random().unwrap();
        assert!(k.expose(|b| b.iter().any(|x| *x != 0)));
        // The type intentionally has no Debug, so `format!("{k:?}")` would not compile.
    }
}
