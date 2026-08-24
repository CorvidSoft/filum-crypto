use crate::error::{FilumCryptoError, Result};

pub(crate) const BLOB_DOMAIN: &[u8] = b"filum-crypto/v2/blob";

pub(crate) fn blob_segment_aad(blob_id: &str) -> Result<Vec<u8>> {
    let id = blob_id.as_bytes();
    if id.is_empty() {
        return Err(FilumCryptoError::InvalidContext);
    }
    let len = u32::try_from(id.len()).map_err(|_| FilumCryptoError::InvalidContext)?;
    let mut aad = Vec::with_capacity(BLOB_DOMAIN.len() + 4 + id.len());
    aad.extend_from_slice(BLOB_DOMAIN);
    aad.extend_from_slice(&len.to_be_bytes());
    aad.extend_from_slice(id);
    Ok(aad)
}

pub(crate) const FIELD_DOMAIN: &[u8] = b"filum-crypto/v2/field";

pub(crate) fn field_aad(record_id: &str, field_name: &str) -> Result<Vec<u8>> {
    let record = record_id.as_bytes();
    let field = field_name.as_bytes();
    if record.is_empty() || field.is_empty() {
        return Err(FilumCryptoError::InvalidContext);
    }
    let record_len = u32::try_from(record.len()).map_err(|_| FilumCryptoError::InvalidContext)?;
    let field_len = u32::try_from(field.len()).map_err(|_| FilumCryptoError::InvalidContext)?;
    let mut aad = Vec::with_capacity(FIELD_DOMAIN.len() + 4 + record.len() + 4 + field.len());
    aad.extend_from_slice(FIELD_DOMAIN);
    aad.extend_from_slice(&record_len.to_be_bytes());
    aad.extend_from_slice(record);
    aad.extend_from_slice(&field_len.to_be_bytes());
    aad.extend_from_slice(field);
    Ok(aad)
}

pub(crate) fn blob_wrap_aad(
    blob_id: &str,
    version: u8,
    nonce_prefix: &[u8; 7],
    chunk_size_be: [u8; 4],
) -> Result<Vec<u8>> {
    let mut aad = blob_segment_aad(blob_id)?;
    aad.reserve(1 + nonce_prefix.len() + chunk_size_be.len());
    aad.push(version);
    aad.extend_from_slice(nonce_prefix);
    aad.extend_from_slice(&chunk_size_be);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FilumCryptoError;

    #[test]
    fn blob_segment_aad_golden_bytes() {
        let aad = blob_segment_aad("abc").unwrap();
        let mut expected = b"filum-crypto/v2/blob".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 3]);
        expected.extend_from_slice(b"abc");
        assert_eq!(aad, expected);
    }

    #[test]
    fn blob_segment_aad_length_prefix_counts_bytes_not_chars() {
        let aad = blob_segment_aad("é").unwrap();
        let mut expected = b"filum-crypto/v2/blob".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 2]);
        expected.extend_from_slice("é".as_bytes());
        assert_eq!(aad, expected);
    }

    #[test]
    fn blob_wrap_aad_golden_bytes() {
        let aad = blob_wrap_aad("abc", 2, &[1, 2, 3, 4, 5, 6, 7], [0, 16, 0, 0]).unwrap();
        let mut expected = b"filum-crypto/v2/blob".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 3]);
        expected.extend_from_slice(b"abc");
        expected.push(2);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
        expected.extend_from_slice(&[0, 16, 0, 0]);
        assert_eq!(aad, expected);
    }

    #[test]
    fn empty_blob_id_is_invalid_context() {
        assert!(matches!(
            blob_segment_aad(""),
            Err(FilumCryptoError::InvalidContext)
        ));
        assert!(matches!(
            blob_wrap_aad("", 2, &[0u8; 7], [0u8; 4]),
            Err(FilumCryptoError::InvalidContext)
        ));
    }

    #[test]
    fn field_aad_golden_bytes() {
        let aad = field_aad("rec-1", "name").unwrap();
        let mut expected = b"filum-crypto/v2/field".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 5]);
        expected.extend_from_slice(b"rec-1");
        expected.extend_from_slice(&[0, 0, 0, 4]);
        expected.extend_from_slice(b"name");
        assert_eq!(aad, expected);
    }

    #[test]
    fn field_aad_length_prefixes_prevent_boundary_ambiguity() {
        let ab_c = field_aad("ab", "c").unwrap();
        let a_bc = field_aad("a", "bc").unwrap();
        assert_ne!(ab_c, a_bc);
    }

    #[test]
    fn empty_field_identifiers_are_invalid_context() {
        assert!(matches!(
            field_aad("", "name"),
            Err(FilumCryptoError::InvalidContext)
        ));
        assert!(matches!(
            field_aad("rec-1", ""),
            Err(FilumCryptoError::InvalidContext)
        ));
        assert!(matches!(
            field_aad("", ""),
            Err(FilumCryptoError::InvalidContext)
        ));
    }
}
