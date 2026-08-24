use aes_gcm::aead::stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use rand_core::{OsRng, RngCore};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::aad;
use crate::error::{FilumCryptoError, Result};

const VERSION: u8 = 2;

const WRAPPED_KEY_LEN: usize = 60;

const NONCE_PREFIX_LEN: usize = 7;
const HEADER_LEN: usize = 1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN + 4;

pub const CHUNK_SIZE: usize = 1024 * 1024;

fn wrap_data_key(
    data_key: &[u8; 32],
    wrapping_key: &[u8; 32],
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN]> {
    let mut wrap_iv = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut wrap_iv)
        .map_err(|_| FilumCryptoError::Randomness)?;

    let wrapper = Aes256Gcm::new(wrapping_key.into());
    let wrapped_key_ct = wrapper
        .encrypt(
            &wrap_iv.into(),
            Payload {
                msg: data_key.as_slice(),
                aad,
            },
        )
        .map_err(|_| FilumCryptoError::Aead)?;

    if wrapped_key_ct.len() != WRAPPED_KEY_LEN - 12 {
        return Err(FilumCryptoError::Aead);
    }
    let mut out = [0u8; WRAPPED_KEY_LEN];
    out[..12].copy_from_slice(&wrap_iv);
    out[12..].copy_from_slice(&wrapped_key_ct);
    Ok(out)
}

fn unwrap_data_key(
    wrapped: &[u8],
    wrapping_key: &[u8; 32],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(FilumCryptoError::Aead);
    }
    let (wrap_iv_bytes, wrapped_ct) = wrapped.split_at(12);
    let mut wrap_iv = [0u8; 12];
    wrap_iv.copy_from_slice(wrap_iv_bytes);

    let wrapper = Aes256Gcm::new(wrapping_key.into());
    let data_key_vec = Zeroizing::new(
        wrapper
            .decrypt(
                &wrap_iv.into(),
                Payload {
                    msg: wrapped_ct,
                    aad,
                },
            )
            .map_err(|_| FilumCryptoError::Aead)?,
    );
    if data_key_vec.len() != 32 {
        return Err(FilumCryptoError::Aead);
    }
    let mut data_key = Zeroizing::new([0u8; 32]);
    data_key.copy_from_slice(&data_key_vec);
    Ok(data_key)
}

fn write_header(
    out: &mut Vec<u8>,
    wrapped_key: &[u8; WRAPPED_KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
) {
    out.push(VERSION);
    out.extend_from_slice(wrapped_key);
    out.extend_from_slice(nonce_prefix);
    out.extend_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
}

pub fn encrypt_chunked(
    plaintext: &[u8],
    wrapping_key: &[u8; 32],
    blob_id: &str,
) -> Result<Vec<u8>> {
    let seg_aad = aad::blob_segment_aad(blob_id)?;

    let mut data_key = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut data_key[..])
        .map_err(|_| FilumCryptoError::Randomness)?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_prefix)
        .map_err(|_| FilumCryptoError::Randomness)?;
    let wrap_aad = aad::blob_wrap_aad(
        blob_id,
        VERSION,
        &nonce_prefix,
        (CHUNK_SIZE as u32).to_be_bytes(),
    )?;
    let wrapped = wrap_data_key(&data_key, wrapping_key, &wrap_aad)?;

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 64);
    write_header(&mut out, &wrapped, &nonce_prefix);

    let cipher = Aes256Gcm::new((&*data_key).into());
    let mut enc = EncryptorBE32::from_aead(cipher, (&nonce_prefix).into());

    let full_chunks = plaintext.len() / CHUNK_SIZE;
    for i in 0..full_chunks {
        let start = i * CHUNK_SIZE;
        out.extend_from_slice(
            &enc.encrypt_next(Payload {
                msg: &plaintext[start..start + CHUNK_SIZE],
                aad: &seg_aad,
            })
            .map_err(|_| FilumCryptoError::Aead)?,
        );
    }
    out.extend_from_slice(
        &enc.encrypt_last(Payload {
            msg: &plaintext[full_chunks * CHUNK_SIZE..],
            aad: &seg_aad,
        })
        .map_err(|_| FilumCryptoError::Aead)?,
    );
    Ok(out)
}

pub fn decrypt_chunked(framed: &[u8], wrapping_key: &[u8; 32], blob_id: &str) -> Result<Vec<u8>> {
    let seg_aad = aad::blob_segment_aad(blob_id)?;

    if framed.len() < HEADER_LEN || framed[0] != VERSION {
        return Err(FilumCryptoError::Aead);
    }
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix
        .copy_from_slice(&framed[1 + WRAPPED_KEY_LEN..1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN]);
    let cs_off = 1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN;
    let chunk_size = u32::from_be_bytes(framed[cs_off..cs_off + 4].try_into().unwrap()) as usize;

    if chunk_size != CHUNK_SIZE {
        return Err(FilumCryptoError::Aead);
    }

    let wrap_aad = aad::blob_wrap_aad(
        blob_id,
        VERSION,
        &nonce_prefix,
        (CHUNK_SIZE as u32).to_be_bytes(),
    )?;
    let data_key = unwrap_data_key(&framed[1..1 + WRAPPED_KEY_LEN], wrapping_key, &wrap_aad)?;
    let ct_chunk = chunk_size + 16;

    let cipher = Aes256Gcm::new((&*data_key).into());
    let mut dec = DecryptorBE32::from_aead(cipher, (&nonce_prefix).into());

    let body = &framed[HEADER_LEN..];
    let mut out = Vec::with_capacity(body.len());
    let mut it = body.chunks(ct_chunk).peekable();
    if it.peek().is_none() {
        return Err(FilumCryptoError::Aead);
    }
    while let Some(chunk) = it.next() {
        if it.peek().is_some() {
            out.extend_from_slice(
                &dec.decrypt_next(Payload {
                    msg: chunk,
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            );
        } else {
            out.extend_from_slice(
                &dec.decrypt_last(Payload {
                    msg: chunk,
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            );
            break;
        }
    }
    Ok(out)
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r
            .read(&mut buf[filled..])
            .map_err(|_| FilumCryptoError::Io)?
        {
            0 => break,
            k => filled += k,
        }
    }
    Ok(filled)
}

pub fn encrypt_file_chunked(
    input: &Path,
    output: &Path,
    wrapping_key: &[u8; 32],
    blob_id: &str,
) -> Result<()> {
    let seg_aad = aad::blob_segment_aad(blob_id)?;

    let mut data_key = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut data_key[..])
        .map_err(|_| FilumCryptoError::Randomness)?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_prefix)
        .map_err(|_| FilumCryptoError::Randomness)?;
    let wrap_aad = aad::blob_wrap_aad(
        blob_id,
        VERSION,
        &nonce_prefix,
        (CHUNK_SIZE as u32).to_be_bytes(),
    )?;
    let wrapped = wrap_data_key(&data_key, wrapping_key, &wrap_aad)?;

    let mut fin =
        std::io::BufReader::new(std::fs::File::open(input).map_err(|_| FilumCryptoError::Io)?);
    let mut fout =
        std::io::BufWriter::new(std::fs::File::create(output).map_err(|_| FilumCryptoError::Io)?);

    let mut header = Vec::with_capacity(HEADER_LEN);
    write_header(&mut header, &wrapped, &nonce_prefix);
    fout.write_all(&header).map_err(|_| FilumCryptoError::Io)?;

    let cipher = Aes256Gcm::new((&*data_key).into());
    let mut enc = EncryptorBE32::from_aead(cipher, (&nonce_prefix).into());

    let mut buf = vec![0u8; CHUNK_SIZE];

    let mut pending: Option<Vec<u8>> = None;
    loop {
        let n = read_full(&mut fin, &mut buf)?;
        if let Some(prev) = pending.take() {
            fout.write_all(
                &enc.encrypt_next(Payload {
                    msg: &prev[..],
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            )
            .map_err(|_| FilumCryptoError::Io)?;
        }
        if n < CHUNK_SIZE {
            fout.write_all(
                &enc.encrypt_last(Payload {
                    msg: &buf[..n],
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            )
            .map_err(|_| FilumCryptoError::Io)?;
            break;
        }
        pending = Some(buf[..n].to_vec());
    }
    fout.flush().map_err(|_| FilumCryptoError::Io)?;
    Ok(())
}

struct TempCleanup<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for TempCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

fn sibling_temp_path(output: &Path) -> Result<std::path::PathBuf> {
    let mut suffix = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|_| FilumCryptoError::Randomness)?;
    let mut name = output
        .file_name()
        .ok_or(FilumCryptoError::Io)?
        .to_os_string();
    name.push(format!(".{:016x}.part", u64::from_be_bytes(suffix)));
    Ok(output.with_file_name(name))
}

pub fn decrypt_file_chunked(
    input: &Path,
    output: &Path,
    wrapping_key: &[u8; 32],
    blob_id: &str,
) -> Result<()> {
    let seg_aad = aad::blob_segment_aad(blob_id)?;

    let mut fin =
        std::io::BufReader::new(std::fs::File::open(input).map_err(|_| FilumCryptoError::Io)?);
    let mut header = [0u8; HEADER_LEN];
    fin.read_exact(&mut header)
        .map_err(|_| FilumCryptoError::Io)?;
    if header[0] != VERSION {
        return Err(FilumCryptoError::Aead);
    }
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix
        .copy_from_slice(&header[1 + WRAPPED_KEY_LEN..1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN]);
    let cs_off = 1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN;
    let chunk_size = u32::from_be_bytes(header[cs_off..cs_off + 4].try_into().unwrap()) as usize;

    if chunk_size != CHUNK_SIZE {
        return Err(FilumCryptoError::Aead);
    }

    let wrap_aad = aad::blob_wrap_aad(
        blob_id,
        VERSION,
        &nonce_prefix,
        (CHUNK_SIZE as u32).to_be_bytes(),
    )?;
    let data_key = unwrap_data_key(&header[1..1 + WRAPPED_KEY_LEN], wrapping_key, &wrap_aad)?;
    let ct_chunk = chunk_size + 16;

    let cipher = Aes256Gcm::new((&*data_key).into());
    let mut dec = DecryptorBE32::from_aead(cipher, (&nonce_prefix).into());

    let tmp = sibling_temp_path(output)?;
    let mut cleanup = TempCleanup {
        path: &tmp,
        armed: true,
    };
    let mut fout =
        std::io::BufWriter::new(std::fs::File::create(&tmp).map_err(|_| FilumCryptoError::Io)?);

    let mut buf = vec![0u8; ct_chunk];
    let mut pending: Option<Vec<u8>> = None;
    loop {
        let n = read_full(&mut fin, &mut buf)?;
        if let Some(prev) = pending.take() {
            fout.write_all(
                &dec.decrypt_next(Payload {
                    msg: &prev[..],
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            )
            .map_err(|_| FilumCryptoError::Io)?;
        }
        if n < ct_chunk {
            fout.write_all(
                &dec.decrypt_last(Payload {
                    msg: &buf[..n],
                    aad: &seg_aad,
                })
                .map_err(|_| FilumCryptoError::Aead)?,
            )
            .map_err(|_| FilumCryptoError::Io)?;
            break;
        }
        pending = Some(buf[..n].to_vec());
    }
    fout.flush().map_err(|_| FilumCryptoError::Io)?;

    fout.get_ref()
        .sync_all()
        .map_err(|_| FilumCryptoError::Io)?;
    drop(fout);
    std::fs::rename(&tmp, output).map_err(|_| FilumCryptoError::Io)?;
    cleanup.armed = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZES: &[usize] = &[
        0,
        1,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        3 * CHUNK_SIZE + 7,
    ];

    const BLOB_ID: &str = "blob-a";
    const OTHER_BLOB_ID: &str = "blob-b";

    fn make_plaintext(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn chunked_in_memory_round_trip_all_sizes() {
        let key = [42u8; 32];
        for &len in SIZES {
            let pt = make_plaintext(len);
            let framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();
            let recovered = decrypt_chunked(&framed, &key, BLOB_ID).unwrap();
            assert_eq!(recovered, pt, "size {len} round-trip mismatch");
        }
    }

    #[test]
    fn chunked_file_round_trip_all_sizes() {
        let key = [42u8; 32];
        for &len in SIZES {
            let pt = make_plaintext(len);

            let src = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(src.path(), &pt).unwrap();
            let enc = tempfile::NamedTempFile::new().unwrap();
            let dec = tempfile::NamedTempFile::new().unwrap();

            encrypt_file_chunked(src.path(), enc.path(), &key, BLOB_ID).unwrap();
            decrypt_file_chunked(enc.path(), dec.path(), &key, BLOB_ID).unwrap();

            let recovered = std::fs::read(dec.path()).unwrap();
            assert_eq!(recovered, pt, "size {len} file round-trip mismatch");
        }
    }

    #[test]
    fn in_memory_and_file_formats_are_interchangeable() {
        let key = [42u8; 32];
        for &len in SIZES {
            let pt = make_plaintext(len);

            {
                let framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();
                let enc = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(enc.path(), &framed).unwrap();
                let dec = tempfile::NamedTempFile::new().unwrap();
                decrypt_file_chunked(enc.path(), dec.path(), &key, BLOB_ID).unwrap();
                let recovered = std::fs::read(dec.path()).unwrap();
                assert_eq!(recovered, pt, "size {len} mem-enc/file-dec mismatch");
            }

            {
                let src = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(src.path(), &pt).unwrap();
                let enc = tempfile::NamedTempFile::new().unwrap();
                encrypt_file_chunked(src.path(), enc.path(), &key, BLOB_ID).unwrap();
                let framed = std::fs::read(enc.path()).unwrap();
                let recovered = decrypt_chunked(&framed, &key, BLOB_ID).unwrap();
                assert_eq!(recovered, pt, "size {len} file-enc/mem-dec mismatch");
            }
        }
    }

    #[test]
    fn encrypted_blob_has_version_2() {
        let key = [42u8; 32];
        let framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        assert_eq!(framed[0], 2);
    }

    #[test]
    fn transplanted_blob_id_fails_in_memory() {
        let key = [42u8; 32];
        let framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        assert!(matches!(
            decrypt_chunked(&framed, &key, OTHER_BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn transplanted_blob_id_fails_file_codec() {
        let key = [42u8; 32];
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), b"some data").unwrap();
        let enc = tempfile::NamedTempFile::new().unwrap();
        encrypt_file_chunked(src.path(), enc.path(), &key, BLOB_ID).unwrap();

        let dec = tempfile::NamedTempFile::new().unwrap();
        assert!(matches!(
            decrypt_file_chunked(enc.path(), dec.path(), &key, OTHER_BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn transplanted_blob_id_fails_mem_encrypt_file_decrypt() {
        let key = [42u8; 32];
        let framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        let enc = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(enc.path(), &framed).unwrap();

        let dec = tempfile::NamedTempFile::new().unwrap();
        assert!(matches!(
            decrypt_file_chunked(enc.path(), dec.path(), &key, OTHER_BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn transplanted_blob_id_fails_file_encrypt_mem_decrypt() {
        let key = [42u8; 32];
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), b"some data").unwrap();
        let enc = tempfile::NamedTempFile::new().unwrap();
        encrypt_file_chunked(src.path(), enc.path(), &key, BLOB_ID).unwrap();

        let framed = std::fs::read(enc.path()).unwrap();
        assert!(matches!(
            decrypt_chunked(&framed, &key, OTHER_BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn crafted_version_1_blob_rejected() {
        let key = [42u8; 32];
        let mut framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        framed[0] = 1;
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn tampered_version_byte_fails() {
        let key = [42u8; 32];
        let mut framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        framed[0] ^= 0xFF;
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn tampered_wrapped_key_byte_fails() {
        let key = [42u8; 32];
        let mut framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();

        framed[20] ^= 1;
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn tampered_nonce_prefix_byte_fails() {
        let key = [42u8; 32];
        let mut framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        framed[1 + WRAPPED_KEY_LEN] ^= 1;
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn empty_blob_id_rejected_in_memory() {
        let key = [42u8; 32];
        assert!(matches!(
            encrypt_chunked(b"some data", &key, ""),
            Err(FilumCryptoError::InvalidContext)
        ));
        let framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        assert!(matches!(
            decrypt_chunked(&framed, &key, ""),
            Err(FilumCryptoError::InvalidContext)
        ));
    }

    #[test]
    fn empty_blob_id_rejected_file_codec() {
        let key = [42u8; 32];
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), b"some data").unwrap();
        let enc = tempfile::NamedTempFile::new().unwrap();
        assert!(matches!(
            encrypt_file_chunked(src.path(), enc.path(), &key, ""),
            Err(FilumCryptoError::InvalidContext)
        ));

        encrypt_file_chunked(src.path(), enc.path(), &key, BLOB_ID).unwrap();
        let dec = tempfile::NamedTempFile::new().unwrap();
        assert!(matches!(
            decrypt_file_chunked(enc.path(), dec.path(), &key, ""),
            Err(FilumCryptoError::InvalidContext)
        ));
    }

    #[test]
    fn chunked_flipped_body_byte_fails() {
        let key = [42u8; 32];
        let pt = make_plaintext(CHUNK_SIZE + 100);
        let mut framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();

        framed[HEADER_LEN + 10] ^= 1;
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn chunked_truncation_fails() {
        let key = [42u8; 32];
        let pt = make_plaintext(CHUNK_SIZE + 100);
        let mut framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();
        framed.truncate(framed.len() - 20);
        assert!(matches!(
            decrypt_chunked(&framed, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn chunked_swapped_chunks_fail() {
        let key = [42u8; 32];

        let pt = make_plaintext(3 * CHUNK_SIZE + 7);
        let framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();

        let ct_chunk = CHUNK_SIZE + 16;
        let body_start = HEADER_LEN;
        let mut tampered = framed.clone();

        let first = body_start;
        let second = body_start + ct_chunk;
        let (a, b) = tampered.split_at_mut(second);
        a[first..first + ct_chunk].swap_with_slice(&mut b[..ct_chunk]);

        assert!(matches!(
            decrypt_chunked(&tampered, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    #[test]
    fn chunked_wrong_wrapping_key_fails() {
        let key1 = [42u8; 32];
        let key2 = [43u8; 32];
        let framed = encrypt_chunked(b"some data", &key1, BLOB_ID).unwrap();
        let result = decrypt_chunked(&framed, &key2, BLOB_ID);
        assert!(matches!(result, Err(FilumCryptoError::Aead)));
    }

    #[test]
    fn chunked_tampered_chunk_size_header_rejected() {
        let key = [42u8; 32];
        let framed = encrypt_chunked(b"some data", &key, BLOB_ID).unwrap();
        let cs_off = 1 + WRAPPED_KEY_LEN + NONCE_PREFIX_LEN;
        let mut tampered = framed.clone();
        tampered[cs_off..cs_off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        assert!(matches!(
            decrypt_chunked(&tampered, &key, BLOB_ID),
            Err(FilumCryptoError::Aead)
        ));
    }

    fn assert_dir_contains_exactly(dir: &Path, expected: &[&str]) {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let mut want: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(names, want, "unexpected directory contents");
    }

    #[test]
    fn decrypt_file_success_leaves_only_output() {
        let key = [42u8; 32];
        let pt = make_plaintext(3 * CHUNK_SIZE + 7);
        let framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let enc_path = dir.path().join("blob.enc");
        std::fs::write(&enc_path, &framed).unwrap();
        let out_path = dir.path().join("out.bin");

        decrypt_file_chunked(&enc_path, &out_path, &key, BLOB_ID).unwrap();

        let recovered = std::fs::read(&out_path).unwrap();
        assert_eq!(
            recovered, pt,
            "successful decrypt must produce the full file"
        );
        assert_dir_contains_exactly(dir.path(), &["blob.enc", "out.bin"]);
    }

    #[test]
    fn decrypt_file_truncated_at_segment_boundary_leaves_no_output() {
        let key = [42u8; 32];
        let pt = make_plaintext(3 * CHUNK_SIZE + 7);
        let framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let enc_path = dir.path().join("blob.enc");

        let cut = HEADER_LEN + 2 * (CHUNK_SIZE + 16);
        std::fs::write(&enc_path, &framed[..cut]).unwrap();
        let out_path = dir.path().join("out.bin");

        let result = decrypt_file_chunked(&enc_path, &out_path, &key, BLOB_ID);
        assert!(matches!(result, Err(FilumCryptoError::Aead)));
        assert!(
            !out_path.exists(),
            "failed decrypt must not leave partial plaintext at out_path"
        );
        assert_dir_contains_exactly(dir.path(), &["blob.enc"]);
    }

    #[test]
    fn decrypt_file_tampered_midstream_leaves_no_output() {
        let key = [42u8; 32];
        let pt = make_plaintext(2 * CHUNK_SIZE + 100);
        let mut framed = encrypt_chunked(&pt, &key, BLOB_ID).unwrap();

        framed[HEADER_LEN + (CHUNK_SIZE + 16) + 10] ^= 1;

        let dir = tempfile::tempdir().unwrap();
        let enc_path = dir.path().join("blob.enc");
        std::fs::write(&enc_path, &framed).unwrap();
        let out_path = dir.path().join("out.bin");

        let result = decrypt_file_chunked(&enc_path, &out_path, &key, BLOB_ID);
        assert!(matches!(result, Err(FilumCryptoError::Aead)));
        assert!(
            !out_path.exists(),
            "failed decrypt must not leave partial plaintext at out_path"
        );
        assert_dir_contains_exactly(dir.path(), &["blob.enc"]);
    }

    #[test]
    fn decrypt_file_wrong_key_creates_no_files() {
        let key1 = [42u8; 32];
        let key2 = [43u8; 32];
        let framed = encrypt_chunked(b"some data", &key1, BLOB_ID).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let enc_path = dir.path().join("blob.enc");
        std::fs::write(&enc_path, &framed).unwrap();
        let out_path = dir.path().join("out.bin");

        let result = decrypt_file_chunked(&enc_path, &out_path, &key2, BLOB_ID);
        assert!(matches!(result, Err(FilumCryptoError::Aead)));

        assert_dir_contains_exactly(dir.path(), &["blob.enc"]);
    }

    #[test]
    fn aes_gcm_nist_known_answer() {
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let cipher = Aes256Gcm::new(&key.into());
        let ct = cipher.encrypt(&iv.into(), b"".as_ref()).unwrap();

        assert_eq!(hex_to_vec("530f8afbc74536b9a963b4f1c4cb738b"), ct);
    }

    fn hex_to_vec(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
