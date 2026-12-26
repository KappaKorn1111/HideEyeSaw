//! Streaming SHA-256 helpers for intake.

use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// Compute lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Stream SHA-256 from a reader with an optional size ceiling.
///
/// # Errors
/// Returns I/O errors, or an error string when the size ceiling is exceeded.
pub fn sha256_reader(reader: &mut impl Read, max_bytes: u64) -> Result<(String, u64), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| format!("hash read failed: {err}"))?;
        if n == 0 {
            break;
        }
        let n_u64 = n as u64;
        total = total
            .checked_add(n_u64)
            .ok_or_else(|| "hash size overflow".to_string())?;
        if total > max_bytes {
            return Err(format!("content exceeds max_file_size_bytes ({max_bytes})"));
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Hash a file path using streaming reads.
///
/// # Errors
/// Returns I/O or size-limit errors.
pub fn sha256_file(path: &std::path::Path, max_bytes: u64) -> Result<(String, u64), String> {
    let mut file = std::fs::File::open(path).map_err(|err| err.to_string())?;
    sha256_reader(&mut file, max_bytes)
}

/// Copy while hashing, enforcing a size ceiling.
///
/// # Errors
/// Returns I/O or size-limit errors.
pub fn copy_hash(
    reader: &mut impl Read,
    writer: &mut impl io::Write,
    max_bytes: u64,
) -> Result<(String, u64), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| format!("copy read failed: {err}"))?;
        if n == 0 {
            break;
        }
        let n_u64 = n as u64;
        total = total
            .checked_add(n_u64)
            .ok_or_else(|| "copy size overflow".to_string())?;
        if total > max_bytes {
            return Err(format!("content exceeds max_file_size_bytes ({max_bytes})"));
        }
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .map_err(|err| format!("copy write failed: {err}"))?;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Validate a lowercase hex SHA-256 string.
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}
