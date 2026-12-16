//! Key separation.
//!
//! These tests exist because an earlier revision of the design derived the data key from the
//! record id alone, which meant every field of a credential shared one key. The integrity
//! property still held (the AAD bound each ciphertext to its field) so the bug was invisible;
//! only the confidentiality invariant was broken. Each property below is now a test rather
//! than a comment. See ADR-0004 and ADR-0005.
// Fixture builders in this file are deliberately explicit about every field.
#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::field_reassign_with_default
)]

use apiwall_core::ids::{new_id, OwnerKind};
use apiwall_crypto::aead::{open, seal};
use apiwall_crypto::{Context, Key, Purpose, ENC_VERSION};
use std::collections::HashSet;

const SALT: [u8; 16] = [0x11; 16];

fn ctx(
    purpose: Purpose,
    vault: uuid::Uuid,
    workspace: Option<uuid::Uuid>,
    kind: OwnerKind,
    owner: &str,
    field: &str,
    generation: u32,
    version: u64,
    salt: [u8; 16],
) -> Context {
    Context::with_salt(
        purpose,
        vault,
        workspace,
        kind,
        owner,
        field,
        generation,
        version,
        ENC_VERSION,
        salt,
    )
}

#[test]
fn field_separation() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let cred = "cred-1";

    let a = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        cred,
        "api_key",
        1,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    let b = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        cred,
        "client_secret",
        1,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    let c = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        cred,
        "",
        1,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();

    assert!(
        !a.ct_eq(&b),
        "api_key and client_secret must not share a key"
    );
    assert!(
        !a.ct_eq(&c),
        "an empty field name must not collide with a named field"
    );
    assert!(!b.ct_eq(&c));
}

#[test]
fn generation_separation() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let gen1 = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        "c",
        "api_key",
        1,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    let gen2 = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        "c",
        "api_key",
        2,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    assert!(!gen1.ct_eq(&gen2), "rotation epoch must change the key");
}

#[test]
fn version_separation() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let v1 = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        "c",
        "api_key",
        1,
        1,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    let v2 = ctx(
        Purpose::FieldKey,
        vault,
        Some(ws),
        OwnerKind::Credential,
        "c",
        "api_key",
        1,
        2,
        SALT,
    )
    .derive_key(&wk)
    .unwrap();
    assert!(!v1.ct_eq(&v2), "succeeding versions must not share a key");
}

#[test]
fn salt_separation_covers_ten_thousand_seals() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let mut keys = HashSet::new();
    let mut nonces = HashSet::new();
    let mut ciphertexts = HashSet::new();

    for _ in 0..10_000 {
        // A fresh context carries a fresh salt, exactly as the encryption path does.
        let c = Context::new(
            Purpose::FieldKey,
            vault,
            Some(ws),
            OwnerKind::Credential,
            "c",
            "api_key",
            1,
            1,
        )
        .unwrap();
        let sealed = seal(&c, &wk, b"identical plaintext every time").unwrap();
        let key = c.derive_key(&wk).unwrap();
        assert!(keys.insert(key.expose(|b| *b)), "derived key repeated");
        assert!(
            nonces.insert(sealed.nonce),
            "nonce repeated for distinct keys"
        );
        assert!(
            ciphertexts.insert(sealed.ciphertext.clone()),
            "ciphertext repeated"
        );
    }
    assert_eq!(keys.len(), 10_000);
    assert_eq!(nonces.len(), 10_000);
}

#[test]
fn owner_separation() {
    let wk = Key::random().unwrap();
    let vault_a = new_id();
    let vault_b = new_id();
    let ws_a = new_id();
    let ws_b = new_id();

    let d = |vault, ws, kind, owner| {
        ctx(
            Purpose::FieldKey,
            vault,
            ws,
            kind,
            owner,
            "api_key",
            1,
            1,
            SALT,
        )
        .derive_key(&wk)
        .unwrap()
    };

    let base = d(vault_a, Some(ws_a), OwnerKind::Credential, "c1");
    assert!(
        !base.ct_eq(&d(vault_a, Some(ws_a), OwnerKind::Credential, "c2")),
        "credential"
    );
    assert!(
        !base.ct_eq(&d(vault_a, Some(ws_b), OwnerKind::Credential, "c1")),
        "workspace"
    );
    assert!(
        !base.ct_eq(&d(vault_b, Some(ws_a), OwnerKind::Credential, "c1")),
        "vault"
    );
    assert!(
        !base.ct_eq(&d(vault_a, None, OwnerKind::Credential, "c1")),
        "absent workspace"
    );
    assert!(
        !base.ct_eq(&d(vault_a, Some(ws_a), OwnerKind::ProviderAccount, "c1")),
        "owner kind"
    );
}

#[test]
fn purpose_separation() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = Some(new_id());
    let purposes = [
        Purpose::FieldKey,
        Purpose::MetadataKey,
        Purpose::AuditMac,
        Purpose::Fingerprint,
        Purpose::SearchToken,
        Purpose::BackupKey,
        Purpose::WrapKey,
    ];
    let mut seen = HashSet::new();
    for p in purposes {
        let k = ctx(
            p,
            vault,
            ws,
            OwnerKind::Credential,
            "c",
            "api_key",
            1,
            1,
            SALT,
        )
        .derive_key(&wk)
        .unwrap();
        assert!(
            seen.insert(k.expose(|b| *b)),
            "purpose {p:?} collides with another purpose in the same context"
        );
    }
    assert_eq!(seen.len(), purposes.len());
}

#[test]
fn distinct_salts_never_open_each_others_ciphertext() {
    // The same plaintext, the same owner, the same field, different salts: the ciphertext of
    // one must not open under the context of the other. This is the property that makes the
    // one-key-one-message invariant independent of any version counter.
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let mut previous: Option<(Context, Vec<u8>, [u8; 12], [u8; 32])> = None;

    for _ in 0..200 {
        let c = Context::new(
            Purpose::FieldKey,
            vault,
            Some(ws),
            OwnerKind::Credential,
            "c",
            "api_key",
            1,
            1,
        )
        .unwrap();
        let sealed = seal(&c, &wk, b"same").unwrap();
        if let Some((pc, pct, pnonce, pdigest)) = previous {
            assert!(open(
                &pc,
                &wk,
                &sealed.nonce,
                &sealed.ciphertext,
                &sealed.aad_digest
            )
            .is_err());
            assert!(open(&c, &wk, &pnonce, &pct, &pdigest).is_err());
        }
        previous = Some((c, sealed.ciphertext, sealed.nonce, sealed.aad_digest));
    }
}
