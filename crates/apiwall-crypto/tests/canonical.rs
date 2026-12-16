//! Canonical context encoding: injectivity and adversarial inputs.
//!
//! Without length prefixes, a naive concatenation would let `("ab", "c")` and `("a", "bc")`
//! derive the same key. These tests make that class of bug impossible to reintroduce quietly.

use apiwall_core::ids::OwnerKind;
use apiwall_crypto::{Context, Purpose, ENC_VERSION};
use proptest::prelude::*;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Tuple {
    vault: u128,
    workspace: Option<u128>,
    kind: u8,
    owner: String,
    field: String,
    generation: u32,
    version: u64,
    enc_version: u16,
    salt: [u8; 16],
}

fn kind_from_u8(v: u8) -> OwnerKind {
    match v % 6 {
        0 => OwnerKind::Workspace,
        1 => OwnerKind::Credential,
        2 => OwnerKind::ProviderAccount,
        3 => OwnerKind::Tag,
        4 => OwnerKind::Audit,
        _ => OwnerKind::Setting,
    }
}

fn build(t: &Tuple) -> Context {
    Context::with_salt(
        Purpose::FieldKey,
        Uuid::from_u128(t.vault),
        t.workspace.map(Uuid::from_u128),
        kind_from_u8(t.kind),
        t.owner.clone(),
        t.field.clone(),
        t.generation,
        t.version,
        t.enc_version,
        t.salt,
    )
}

/// Short strings drawn from an adversarial alphabet: ASCII, multi-byte Persian, and a
/// zero-width non-joiner (which normalisation must not silently collapse).
fn adversarial_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('a'),
            Just('b'),
            Just(' '),
            Just('\0'),
            Just('\u{200c}'),
            Just('\u{0641}'),
            Just('\u{200e}'),
            Just('-'),
            Just('_'),
        ],
        0..5,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn tuple_strategy() -> impl Strategy<Value = Tuple> {
    (
        0u128..4,
        prop::option::of(0u128..4),
        0u8..6,
        adversarial_string(),
        adversarial_string(),
        0u32..3,
        0u64..3,
        1u16..2,
        prop::array::uniform16(0u8..2),
    )
        .prop_map(
            |(vault, workspace, kind, owner, field, generation, version, enc_version, salt)| {
                Tuple {
                    vault,
                    workspace,
                    kind,
                    owner,
                    field,
                    generation,
                    version,
                    enc_version,
                    salt,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Distinct semantic contexts never share an encoding.
    #[test]
    fn encoding_is_injective_over_adversarial_contexts(a in tuple_strategy(), b in tuple_strategy()) {
        if a == b {
            return Ok(());
        }
        let ea = build(&a).encode().unwrap();
        let eb = build(&b).encode().unwrap();
        prop_assert_ne!(ea, eb, "distinct contexts collided: {:?} vs {:?}", a, b);
    }
}

#[test]
fn concatenation_ambiguity_is_impossible() {
    let base = |owner: &str, field: &str| {
        Context::with_salt(
            Purpose::FieldKey,
            Uuid::nil(),
            None,
            OwnerKind::Credential,
            owner,
            field,
            1,
            1,
            ENC_VERSION,
            [0u8; 16],
        )
        .encode()
        .unwrap()
    };
    // The classic ambiguity pair.
    assert_ne!(base("ab", "c"), base("a", "bc"));
    // Empty against non-empty.
    assert_ne!(base("", "abc"), base("a", "bc"));
    assert_ne!(base("ab", ""), base("ab", " "));
    // NUL inside a value must not act as a separator.
    assert_ne!(base("a\0b", "c"), base("a", "\0bc"));
    // A zero-width non-joiner must not be stripped into a collision.
    assert_ne!(base("a\u{200c}b", "c"), base("ab", "c"));
}

#[test]
fn long_and_multibyte_values_are_supported() {
    let long = "\u{0641}".repeat(300); // 600 bytes, under the u16 limit
    let c = Context::with_salt(
        Purpose::FieldKey,
        Uuid::nil(),
        None,
        OwnerKind::Credential,
        "c",
        long.clone(),
        1,
        1,
        ENC_VERSION,
        [0u8; 16],
    );
    let enc = c.encode().unwrap();
    // Two-byte tag+len prefix plus 600 bytes of UTF-8 content.
    assert!(enc.windows(long.len()).any(|w| w == long.as_bytes()));
}

#[test]
fn oversized_parts_are_rejected_rather_than_truncated() {
    let huge = "x".repeat(u16::MAX as usize + 1);
    let c = Context::with_salt(
        Purpose::FieldKey,
        Uuid::nil(),
        None,
        OwnerKind::Credential,
        huge,
        "f",
        1,
        1,
        ENC_VERSION,
        [0u8; 16],
    );
    assert!(
        c.encode().is_err(),
        "an oversized part must fail, not truncate"
    );
}
