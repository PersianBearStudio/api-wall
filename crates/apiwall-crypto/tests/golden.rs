//! Frozen vectors.
//!
//! A refactor of the canonical encoder or of the key derivation that silently changes its
//! output would make every existing vault unreadable with no error message, because every
//! decryption would simply fail authentication. These vectors turn that into a failing test
//! in CI instead of a support incident.

use apiwall_core::ids::OwnerKind;
use apiwall_crypto::{Context, Key, Purpose, ENC_VERSION};

fn fixed_context() -> Context {
    Context::with_salt(
        Purpose::FieldKey,
        uuid::Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_0000_0001),
        Some(uuid::Uuid::from_u128(
            0x0192_0000_0000_7000_8000_0000_0000_0002,
        )),
        OwnerKind::Credential,
        "cred-0001",
        "api_key",
        1,
        1,
        ENC_VERSION,
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ],
    )
}

const GOLDEN_CONTEXT_HEX: &str = "41504957414c4c010109010010019200000000700080000000000000010200100192000000007000800000000000000203000a63726564656e7469616c040009637265642d303030310500076170695f6b65790600040000000107000800000000000000010800020001090010000102030405060708090a0b0c0d0e0f";
const GOLDEN_DIGEST_HEX: &str = "c28ca7dee48b3f0a681a44f6b3bce957fbf28051b2dd3920414a62c346f6d7e5";
const GOLDEN_FIELD_KEY_HEX: &str =
    "02579fde95e57b8b24d3af0b34798d60b7c7f440bcaff536d893f01fd982aeba";

#[test]
fn canonical_context_golden() {
    let enc = fixed_context().encode().unwrap();
    assert_eq!(hex::encode(&enc), GOLDEN_CONTEXT_HEX);
}

#[test]
fn context_digest_golden() {
    let d = fixed_context().digest().unwrap();
    assert_eq!(hex::encode(d), GOLDEN_DIGEST_HEX);
}

#[test]
fn field_key_golden() {
    let wk = Key::from_bytes([0x42; 32]);
    let k = fixed_context().derive_key(&wk).unwrap();
    assert_eq!(hex::encode(k.expose(|b| *b)), GOLDEN_FIELD_KEY_HEX);
}
