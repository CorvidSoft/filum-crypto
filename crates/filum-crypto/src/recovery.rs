use bip39::{Language, Mnemonic};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

use crate::error::{FilumCryptoError, Result};

pub fn generate_master_secret() -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| FilumCryptoError::Randomness)?;
    Ok(out)
}

pub fn secret_to_phrase(secret: &[u8; 32]) -> Result<String> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, secret)
        .map_err(|_| FilumCryptoError::InvalidKeyLength)?;
    Ok(mnemonic.to_string())
}

pub fn phrase_to_secret(phrase: &str) -> Result<[u8; 32]> {
    let mnemonic = Mnemonic::parse_in(Language::English, phrase)
        .map_err(|_| FilumCryptoError::InvalidPhrase)?;
    let mut entropy = mnemonic.to_entropy();
    if entropy.len() != 32 {
        entropy.zeroize();
        return Err(FilumCryptoError::InvalidPhrase);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&entropy);
    entropy.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_secret_phrase() {
        let secret = [42u8; 32];
        let phrase = secret_to_phrase(&secret).unwrap();
        let recovered = phrase_to_secret(&phrase).unwrap();
        assert_eq!(secret, recovered);
    }

    #[test]
    fn phrase_has_24_words() {
        let secret = [0u8; 32];
        let phrase = secret_to_phrase(&secret).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
    }

    #[test]
    fn invalid_phrase_rejected() {
        let result = phrase_to_secret("not a real phrase");
        assert!(matches!(result, Err(FilumCryptoError::InvalidPhrase)));
    }

    #[test]
    fn twelve_word_phrase_rejected() {
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon about";
        let result = phrase_to_secret(twelve);
        assert!(matches!(result, Err(FilumCryptoError::InvalidPhrase)));
    }

    #[test]
    fn generate_master_secret_succeeds() {
        generate_master_secret().unwrap();
    }
}
