use std::fs;
use std::path::{Path, PathBuf};

use filum_crypto::{Vault, recovery, verify_signature};
use serde::Serialize;

const FIXTURE_MASTER_SECRET: [u8; 32] = [0u8; 32];

const FIXTURE_BLOB_ID: &str = "1f6a7c9e-3b2d-4e8f-a510-6c4d2e0b9a71";
const FIXTURE_RECORD_ID: &str = "8d3e5f10-9a7b-4c2d-b6e4-0f1a2b3c4d5e";

const FIXTURE_FIELD_NAME: &str = "document-record";

#[derive(Serialize)]
struct BlobFixture {
    note: &'static str,
    blob_id: &'static str,
    plaintext_hex: String,

    framed_hex: String,
}

#[derive(Serialize)]
struct MetadataFixture {
    note: &'static str,
    record_id: &'static str,
    field_name: &'static str,
    plaintext_hex: String,
    field: FieldBytes,
}

#[derive(Serialize)]
struct FieldBytes {
    ciphertext_hex: String,
    iv_hex: String,
}

#[derive(Serialize)]
struct SignatureFixture {
    note: &'static str,
    nonce_hex: String,
    public_key_hex: String,
    signature_hex: String,
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("Tests")
        .join("FilumCryptoTests")
        .join("Fixtures")
}

fn write_json<T: Serialize>(path: PathBuf, value: &T) {
    let json = serde_json::to_string_pretty(value).expect("serialize");
    fs::write(&path, json + "\n").expect("write fixture");
    eprintln!("wrote {}", path.display());
}

#[test]
#[ignore = "regenerate with: cargo test -p filum-crypto --test generate_fixtures -- --ignored --nocapture"]
fn regenerate_fixtures() {
    let dir = fixtures_dir();
    fs::create_dir_all(&dir).expect("mkdir fixtures");

    let vault = Vault::open(&FIXTURE_MASTER_SECRET).expect("open vault");

    let blob_plaintext = b"filum-crypto v2 blob fixture".to_vec();
    let framed = vault
        .encrypt_blob(&blob_plaintext, FIXTURE_BLOB_ID)
        .expect("encrypt blob");

    let recovered = vault
        .decrypt_blob(&framed, FIXTURE_BLOB_ID)
        .expect("decrypt blob");
    assert_eq!(recovered, blob_plaintext);
    write_json(
        dir.join("blob_v2.json"),
        &BlobFixture {
            note: "Rust-produced golden. Decrypt with master_secret = [0u8; 32] \
                   and the embedded blob_id.",
            blob_id: FIXTURE_BLOB_ID,
            plaintext_hex: hex::encode(&blob_plaintext),
            framed_hex: hex::encode(&framed),
        },
    );

    let field_plaintext = b"filum-crypto v2 metadata fixture".to_vec();
    let field = vault
        .encrypt_metadata_field(&field_plaintext, FIXTURE_RECORD_ID, FIXTURE_FIELD_NAME)
        .expect("encrypt metadata");
    let recovered = vault
        .decrypt_metadata_field(&field, FIXTURE_RECORD_ID, FIXTURE_FIELD_NAME)
        .expect("decrypt metadata");
    assert_eq!(recovered, field_plaintext);
    write_json(
        dir.join("metadata_v2.json"),
        &MetadataFixture {
            note: "Rust-produced golden. Decrypt with master_secret = [0u8; 32] \
                   and the embedded record_id + field_name.",
            record_id: FIXTURE_RECORD_ID,
            field_name: FIXTURE_FIELD_NAME,
            plaintext_hex: hex::encode(&field_plaintext),
            field: FieldBytes {
                ciphertext_hex: hex::encode(&field.ciphertext),
                iv_hex: hex::encode(field.iv),
            },
        },
    );

    let nonce = [0u8; 32];
    let signature = vault.sign_challenge(&nonce);
    let public_key = vault.device_public_key();
    verify_signature(&public_key, &nonce, &signature.bytes).expect("verify own signature");
    write_json(
        dir.join("signature_v1.json"),
        &SignatureFixture {
            note: "Rust-produced golden. Ed25519 is deterministic given key+nonce.",
            nonce_hex: hex::encode(nonce),
            public_key_hex: hex::encode(public_key),
            signature_hex: hex::encode(signature.bytes),
        },
    );

    let phrase = recovery::secret_to_phrase(&FIXTURE_MASTER_SECRET).expect("to phrase");
    let back = recovery::phrase_to_secret(&phrase).expect("from phrase");
    assert_eq!(back, FIXTURE_MASTER_SECRET);
    eprintln!("BIP39 phrase for [0u8; 32]: {phrase}");
}
