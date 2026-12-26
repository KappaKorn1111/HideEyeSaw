//! Streaming SHA-256 calculation without unbounded memory use.

use crate::error::VaultError;
use hideeyesaw_domain::Sha256Hex;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// Default stream chunk size (64 KiB).
pub const STREAM_CHUNK: usize = 64 * 1024;

/// Streaming hasher state.
#[derive(Debug, Default)]
pub struct StreamHasher {
    hasher: Sha256,
    bytes: u64,
}

impl StreamHasher {
    /// Create a new hasher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Update with a chunk.
    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.bytes = self.bytes.saturating_add(chunk.len() as u64);
    }

    /// Bytes hashed so far.
    #[must_use]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes
    }

    /// Finalize to hex digest.
    #[must_use]
    pub fn finalize(self) -> Sha256Hex {
        let digest = self.hasher.finalize();
        Sha256Hex::parse(&hex::encode(digest)).expect("sha256 hex is always valid")
    }
}

/// Hash a reader while optionally copying to a writer.
///
/// # Errors
/// Returns I/O mapped errors; never loads the full stream into memory.
pub fn hash_reader_to_writer<R: Read, W: Write>(
    reader: &mut R,
    mut writer: Option<&mut W>,
    max_bytes: Option<u64>,
) -> Result<(Sha256Hex, u64), VaultError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; STREAM_CHUNK];
    let mut total = 0_u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| VaultError::ResourceLimit("size overflow".into()))?;
        if let Some(max) = max_bytes {
            if total > max {
                return Err(VaultError::ResourceLimit(format!(
                    "content exceeds max_bytes={max}"
                )));
            }
        }
        hasher.update(&buf[..n]);
        if let Some(w) = writer.as_deref_mut() {
            w.write_all(&buf[..n])
                .map_err(|err| VaultError::Persistence(err.to_string()))?;
        }
    }
    if let Some(w) = writer {
        w.flush()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
    }
    let digest = Sha256Hex::parse(&hex::encode(hasher.finalize()))
        .map_err(|err| VaultError::Validation(err.to_string()))?;
    Ok((digest, total))
}

/// Hash a file by streaming.
///
/// # Errors
/// Returns persistence errors when the file cannot be read.
pub fn hash_file(path: &Path, max_bytes: Option<u64>) -> Result<(Sha256Hex, u64), VaultError> {
    let mut file = File::open(path).map_err(|err| VaultError::Persistence(err.to_string()))?;
    hash_reader_to_writer::<File, File>(&mut file, None, max_bytes)
}

/// Copy `src` to `dst` while hashing.
///
/// # Errors
/// Returns persistence errors on I/O failure.
pub fn copy_hash(
    src: &Path,
    dst: &Path,
    max_bytes: Option<u64>,
) -> Result<(Sha256Hex, u64), VaultError> {
    let mut input = File::open(src).map_err(|err| VaultError::Persistence(err.to_string()))?;
    let mut output = File::create(dst).map_err(|err| VaultError::Persistence(err.to_string()))?;
    hash_reader_to_writer(&mut input, Some(&mut output), max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn streams_known_vector() {
        let mut reader = Cursor::new(b"abc");
        let (digest, size) = hash_reader_to_writer::<_, File>(&mut reader, None, None).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            digest.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn enforces_max_bytes() {
        let mut reader = Cursor::new(vec![1_u8; 100]);
        let err = hash_reader_to_writer::<_, File>(&mut reader, None, Some(10)).unwrap_err();
        assert!(matches!(err, VaultError::ResourceLimit(_)));
    }
}
