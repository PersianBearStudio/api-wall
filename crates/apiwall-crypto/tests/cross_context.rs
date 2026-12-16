//! Cross-context rejection: ciphertext must not open anywhere but where it was written.

use apiwall_core::ids::{new_id, OwnerKind};
use apiwall_crypto::aead::{open, seal};
use apiwall_crypto::{Context, Key, Purpose, ENC_VERSION, SCHEME_VERSION};

fn base() -> Context {
    Context::with_salt(
        Purpose::FieldKey,
        new_id(),
        Some(new_id()),
        OwnerKind::Credential,
        "cred-1",
        "api_key",
        1,
        1,
        ENC_VERSION,
        [0x33; 16],
    )
}

#[test]
fn every_single_field_variation_is_rejected() {
    let wk = Key::random().unwrap();
    let a = base();
    let sealed = seal(&a, &wk, b"secret-value").unwrap();

    let mut variations: Vec<(&str, Context)> = Vec::new();

    let mut c = a.clone();
    c.field = "client_secret".into();
    variations.push(("field", c));

    let mut c = a.clone();
    c.owner_id = "cred-2".into();
    variations.push(("owner", c));

    let mut c = a.clone();
    c.workspace_id = Some(new_id());
    variations.push(("workspace", c));

    let mut c = a.clone();
    c.workspace_id = None;
    variations.push(("workspace removed", c));

    let mut c = a.clone();
    c.vault_id = new_id();
    variations.push(("vault", c));

    let mut c = a.clone();
    c.key_generation = 2;
    variations.push(("generation", c));

    let mut c = a.clone();
    c.record_version = 2;
    variations.push(("version", c));

    let mut c = a.clone();
    c.kdf_salt = [0x34; 16];
    variations.push(("salt", c));

    let mut c = a.clone();
    c.enc_version = 2;
    variations.push(("enc_version", c));

    let mut c = a.clone();
    c.purpose = Purpose::MetadataKey;
    variations.push(("purpose", c));

    let mut c = a.clone();
    c.owner_kind = OwnerKind::Tag;
    variations.push(("owner kind", c));

    let mut c = a.clone();
    c.scheme_version = SCHEME_VERSION + 1;
    variations.push(("scheme", c));

    for (label, ctx) in variations {
        assert!(
            open(
                &ctx,
                &wk,
                &sealed.nonce,
                &sealed.ciphertext,
                &sealed.aad_digest
            )
            .is_err(),
            "ciphertext opened under a different {label}"
        );
    }
}

#[test]
fn swapping_rows_between_fields_is_detected() {
    let wk = Key::random().unwrap();
    let vault = new_id();
    let ws = new_id();
    let mk = |field: &str| {
        Context::with_salt(
            Purpose::FieldKey,
            vault,
            Some(ws),
            OwnerKind::Credential,
            "cred-1",
            field,
            1,
            1,
            ENC_VERSION,
            [0x44; 16],
        )
    };
    let key_ctx = mk("api_key");
    let secret_ctx = mk("client_secret");
    let key_sealed = seal(&key_ctx, &wk, b"the api key").unwrap();
    let secret_sealed = seal(&secret_ctx, &wk, b"the client secret").unwrap();

    // Simulate an attacker moving the api_key row into the client_secret slot.
    assert!(open(
        &secret_ctx,
        &wk,
        &key_sealed.nonce,
        &key_sealed.ciphertext,
        &key_sealed.aad_digest
    )
    .is_err());
    assert!(open(
        &key_ctx,
        &wk,
        &secret_sealed.nonce,
        &secret_sealed.ciphertext,
        &secret_sealed.aad_digest
    )
    .is_err());
}

#[test]
fn generation_downgrade_is_detected() {
    // A record re-sealed under generation 2 must not open under generation 1, which is what a
    // stale backup of the key material would present.
    let wk1 = Key::random().unwrap();
    let wk2 = Key::random().unwrap();
    let gen1 = Context::with_salt(
        Purpose::FieldKey,
        new_id(),
        None,
        OwnerKind::Credential,
        "c",
        "api_key",
        1,
        1,
        ENC_VERSION,
        [0x55; 16],
    );
    let gen2 = Context::with_salt(
        Purpose::FieldKey,
        new_id(),
        None,
        OwnerKind::Credential,
        "c",
        "api_key",
        2,
        1,
        ENC_VERSION,
        [0x55; 16],
    );
    let sealed = seal(&gen2, &wk2, b"rotated").unwrap();
    assert!(open(
        &gen2,
        &wk1,
        &sealed.nonce,
        &sealed.ciphertext,
        &sealed.aad_digest
    )
    .is_err());
    assert!(open(
        &gen1,
        &wk2,
        &sealed.nonce,
        &sealed.ciphertext,
        &sealed.aad_digest
    )
    .is_err());
}
