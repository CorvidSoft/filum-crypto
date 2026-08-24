# filum-crypto

Open-source cryptographic core for [Filum](https://filumapp.com) — a zero-knowledge document vault for iPhone.

MIT-licensed. Pure Rust. Auditable in isolation from the rest of the app.

## What this crate provides

- **Envelope encryption** for documents — AES-256-GCM with per-blob random data keys, wrapped under a master key derived from a 256-bit secret
- **Field-level metadata encryption** — AES-256-GCM, used for sensitive SQLite columns on the device
- **Key derivation** — HKDF-SHA256 from a 32-byte master secret to all subkeys
- **24-word BIP39 recovery phrase** ↔ master secret
- **Ed25519 device challenge-response signing** for backend authentication

The public API is a single `Vault` type plus a few stateless functions in the `recovery` module. See [`crates/filum-crypto/src/lib.rs`](crates/filum-crypto/src/lib.rs).

## Building

```bash
cargo build --workspace
cargo test --workspace
```

To regenerate the Swift bindings after a UDL or binding-layer change:

```bash
./scripts/build.sh
```

This produces `Sources/FilumCrypto/FilumCrypto.swift` (and the matching `filum_cryptoFFI.h` + `.modulemap`) from the UDL definition in `crates/filum-crypto-uniffi/src/filum_crypto.udl`. The regenerated files are committed alongside the change that triggered them.

## Reporting security issues

Email security@filumapp.com. Do not file public GitHub issues for security matters.

## License

MIT — see [LICENSE](LICENSE).
