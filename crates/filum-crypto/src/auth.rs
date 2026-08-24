use ed25519_dalek::{Signature, Signer, SigningKey};

use crate::error::{FilumCryptoError, Result};

#[derive(Clone)]
pub struct DeviceSignature {
    pub bytes: [u8; 64],
}

impl core::fmt::Debug for DeviceSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceSignature")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

pub const ATTEST_DOMAIN: &[u8] = b"filum-crypto/v1/attest";

fn domain_separated(message: &[u8]) -> Vec<u8> {
    debug_assert!(ATTEST_DOMAIN.len() <= u8::MAX as usize);
    let mut buf = Vec::with_capacity(1 + ATTEST_DOMAIN.len() + message.len());
    buf.push(ATTEST_DOMAIN.len() as u8);
    buf.extend_from_slice(ATTEST_DOMAIN);
    buf.extend_from_slice(message);
    buf
}

pub(crate) fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

pub(crate) fn sign_challenge(key: &SigningKey, message: &[u8]) -> DeviceSignature {
    let sig = key.sign(&domain_separated(message));
    DeviceSignature {
        bytes: sig.to_bytes(),
    }
}

pub(crate) fn public_key_bytes(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

pub fn verify_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| FilumCryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(&domain_separated(message), &sig)
        .map_err(|_| FilumCryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let seed = [9u8; 32];
        let key = signing_key_from_seed(&seed);
        let nonce = b"backend-issued-nonce";
        let sig = sign_challenge(&key, nonce);
        let pk = public_key_bytes(&key);
        verify_signature(&pk, nonce, &sig.bytes).unwrap();
    }

    #[test]
    fn signature_is_over_the_domain_separated_message() {
        let seed = [9u8; 32];
        let key = signing_key_from_seed(&seed);
        let message = b"backend-issued-nonce";
        let sig = sign_challenge(&key, message);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes(&key)).unwrap();
        let signature = Signature::from_bytes(&sig.bytes);

        assert!(vk.verify_strict(message, &signature).is_err());

        let mut raw = ATTEST_DOMAIN.to_vec();
        raw.extend_from_slice(message);
        assert!(vk.verify_strict(&raw, &signature).is_err());

        let mut expected = vec![ATTEST_DOMAIN.len() as u8];
        expected.extend_from_slice(ATTEST_DOMAIN);
        expected.extend_from_slice(message);
        assert!(vk.verify_strict(&expected, &signature).is_ok());
    }

    #[test]
    fn signature_is_deterministic_for_same_seed_and_nonce() {
        let seed = [9u8; 32];
        let key = signing_key_from_seed(&seed);
        let nonce = b"nonce";
        let sig1 = sign_challenge(&key, nonce);
        let sig2 = sign_challenge(&key, nonce);
        assert_eq!(sig1.bytes, sig2.bytes);
    }

    #[test]
    fn different_seeds_produce_different_public_keys() {
        let key1 = signing_key_from_seed(&[1u8; 32]);
        let key2 = signing_key_from_seed(&[2u8; 32]);
        assert_ne!(public_key_bytes(&key1), public_key_bytes(&key2));
    }

    #[test]
    fn tampered_nonce_fails_verification() {
        let seed = [9u8; 32];
        let key = signing_key_from_seed(&seed);
        let sig = sign_challenge(&key, b"nonce");
        let pk = public_key_bytes(&key);
        let result = verify_signature(&pk, b"different", &sig.bytes);
        assert!(matches!(result, Err(FilumCryptoError::InvalidSignature)));
    }

    #[test]
    fn tampered_signature_fails_verification() {
        let seed = [9u8; 32];
        let key = signing_key_from_seed(&seed);
        let sig = sign_challenge(&key, b"nonce");
        let pk = public_key_bytes(&key);
        let mut bad = sig.bytes;
        bad[0] ^= 1;
        let result = verify_signature(&pk, b"nonce", &bad);
        assert!(matches!(result, Err(FilumCryptoError::InvalidSignature)));
    }

    #[test]
    fn invalid_public_key_fails_verification() {
        let result = verify_signature(&[0u8; 32], b"nonce", &[0u8; 64]);
        assert!(matches!(result, Err(FilumCryptoError::InvalidSignature)));
    }
}
