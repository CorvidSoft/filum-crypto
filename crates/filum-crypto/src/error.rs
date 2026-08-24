use thiserror::Error;

#[derive(Debug, Error)]
pub enum FilumCryptoError {
    #[error("AEAD operation failed")]
    Aead,
    #[error("invalid recovery phrase")]
    InvalidPhrase,

    #[error("invalid context identifier")]
    InvalidContext,
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("randomness source unavailable")]
    Randomness,

    #[error("I/O error")]
    Io,
}

pub type Result<T> = std::result::Result<T, FilumCryptoError>;
