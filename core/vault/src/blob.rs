//! Content-addressed blob storage with atomic placement.

use crate::error::VaultError;
use crate::hash_stream::{copy_hash, hash_file};
use crate::path_safety::{apply_sensitive_permissions, ensure_inside_root, reject_symlink_escape};
use hideeyesaw_domain::Sha256Hex;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Content-addressed blob store under `vault/blobs/<aa>/<bb>/<sha256>`.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
    blobs: PathBuf,
    temporary: PathBuf,
    quarantine: PathBuf,
}

impl BlobStore {
    /// Create store paths under vault root (directories may not exist yet).
    #[must_use]
    pub fn new(vault_root: impl Into<PathBuf>) -> Self {
        let root = vault_root.into();
        Self {
            blobs: root.join("blobs"),
            temporary: root.join("temporary"),
            quarantine: root.join("quarantine"),
            root,
        }
    }

    /// Ensure directory layout exists with restrictive permissions.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn initialize(&self) -> Result<(), VaultError> {
        for dir in [
            &self.root,
            &self.blobs,
            &self.temporary,
            &self.quarantine,
            &self.root.join("exports"),
            &self.root.join("audit"),
            &self.root.join("manifests"),
            &self.root.join("metadata"),
        ] {
            fs::create_dir_all(dir).map_err(|err| VaultError::Persistence(err.to_string()))?;
            apply_sensitive_permissions(dir)?;
        }
        Ok(())
    }

    /// Deterministic relative storage reference for a digest.
    #[must_use]
    pub fn storage_reference(digest: &Sha256Hex) -> String {
        let hex = digest.as_str();
        format!("blobs/{}/{}/{}", &hex[0..2], &hex[2..4], hex)
    }

    /// Absolute path for a digest inside the vault.
    ///
    /// # Errors
    /// Returns path safety errors.
    pub fn blob_path(&self, digest: &Sha256Hex) -> Result<PathBuf, VaultError> {
        let rel = PathBuf::from(Self::storage_reference(digest));
        let path = self.root.join(&rel);
        ensure_inside_root(&self.root, &path)?;
        Ok(path)
    }

    /// Whether canonical content already exists.
    ///
    /// # Errors
    /// Returns path errors.
    pub fn exists(&self, digest: &Sha256Hex) -> Result<bool, VaultError> {
        let path = self.blob_path(digest)?;
        Ok(path.is_file())
    }

    /// Count blob files.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn count_blobs(&self) -> Result<u64, VaultError> {
        let mut count = 0_u64;
        if !self.blobs.exists() {
            return Ok(0);
        }
        fn walk(dir: &Path, count: &mut u64) -> Result<(), VaultError> {
            for entry in
                fs::read_dir(dir).map_err(|err| VaultError::Persistence(err.to_string()))?
            {
                let entry = entry.map_err(|err| VaultError::Persistence(err.to_string()))?;
                let ft = entry
                    .file_type()
                    .map_err(|err| VaultError::Persistence(err.to_string()))?;
                if ft.is_dir() {
                    walk(&entry.path(), count)?;
                } else if ft.is_file() {
                    *count += 1;
                }
            }
            Ok(())
        }
        walk(&self.blobs, &mut count)?;
        Ok(count)
    }

    /// Write bytes to a temporary file, hash while streaming, then atomically place.
    ///
    /// Never overwrites an existing blob; caller must treat existence as duplicate.
    ///
    /// # Errors
    /// Returns integrity, path, or persistence errors. Cleans up temp files on failure.
    pub fn store_new_bytes(
        &self,
        bytes: &[u8],
        expected_sha256: Option<&Sha256Hex>,
        expected_size: Option<u64>,
        max_bytes: Option<u64>,
    ) -> Result<(Sha256Hex, u64, String), VaultError> {
        if let Some(max) = max_bytes {
            if (bytes.len() as u64) > max {
                return Err(VaultError::ResourceLimit(format!(
                    "content exceeds max_bytes={max}"
                )));
            }
        }
        let ingest_id = hideeyesaw_domain::EntityId::new_v7();
        let tmp = self.temporary.join(format!("ingest-{ingest_id}.part"));
        ensure_inside_root(&self.root, &tmp)?;
        let result = (|| {
            {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                    .map_err(|err| VaultError::Persistence(err.to_string()))?;
                file.write_all(bytes)
                    .map_err(|err| VaultError::Persistence(err.to_string()))?;
                file.sync_all()
                    .map_err(|err| VaultError::Persistence(err.to_string()))?;
            }
            apply_sensitive_permissions(&tmp)?;
            let (digest, size) = hash_file(&tmp, max_bytes)?;
            if let Some(expected) = expected_size {
                if size != expected {
                    return Err(VaultError::IntegrityRejected(format!(
                        "size mismatch: declared={expected} measured={size}"
                    )));
                }
            }
            if let Some(expected) = expected_sha256 {
                if digest != *expected {
                    return Err(VaultError::IntegrityRejected(
                        "hash mismatch before final placement".into(),
                    ));
                }
            }
            self.finalize_temp(&tmp, &digest)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Ingest from an existing file path (copied via temp, never executes content).
    ///
    /// # Errors
    /// Returns integrity/path/persistence errors.
    pub fn store_new_file(
        &self,
        source: &Path,
        expected_sha256: Option<&Sha256Hex>,
        expected_size: Option<u64>,
        max_bytes: Option<u64>,
    ) -> Result<(Sha256Hex, u64, String), VaultError> {
        // Source paths are outside the vault by design during import. Reject unreadable sources.
        if !source.is_file() {
            return Err(VaultError::NotFound(format!(
                "source file {}",
                source.display()
            )));
        }
        let ingest_id = hideeyesaw_domain::EntityId::new_v7();
        let tmp = self.temporary.join(format!("ingest-{ingest_id}.part"));
        ensure_inside_root(&self.root, &tmp)?;
        let result = (|| {
            let (digest, size) = copy_hash(source, &tmp, max_bytes)?;
            apply_sensitive_permissions(&tmp)?;
            if let Some(expected) = expected_size {
                if size != expected {
                    return Err(VaultError::IntegrityRejected(format!(
                        "size mismatch: declared={expected} measured={size}"
                    )));
                }
            }
            if let Some(expected) = expected_sha256 {
                if digest != *expected {
                    return Err(VaultError::IntegrityRejected(
                        "hash mismatch before final placement".into(),
                    ));
                }
            }
            self.finalize_temp(&tmp, &digest)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    fn finalize_temp(
        &self,
        tmp: &Path,
        digest: &Sha256Hex,
    ) -> Result<(Sha256Hex, u64, String), VaultError> {
        let final_path = self.blob_path(digest)?;
        if final_path.exists() {
            // Do not overwrite; signal duplicate by returning Ok after removing temp.
            let size = fs::metadata(tmp)
                .map_err(|err| VaultError::Persistence(err.to_string()))?
                .len();
            let _ = fs::remove_file(tmp);
            return Ok((digest.clone(), size, Self::storage_reference(digest)));
        }
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).map_err(|err| VaultError::Persistence(err.to_string()))?;
            apply_sensitive_permissions(parent)?;
        }
        // Atomic place: rename temp into CAS path. On collision, treat as duplicate.
        match fs::rename(tmp, &final_path) {
            Ok(()) => {}
            Err(_err) if final_path.exists() => {
                let _ = fs::remove_file(tmp);
                let size = fs::metadata(&final_path)
                    .map_err(|e| VaultError::Persistence(e.to_string()))?
                    .len();
                return Ok((digest.clone(), size, Self::storage_reference(digest)));
            }
            Err(err) => {
                return Err(VaultError::Persistence(err.to_string()));
            }
        }
        apply_sensitive_permissions(&final_path)?;
        // Sync directory best-effort.
        if let Some(parent) = final_path.parent() {
            if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
                let _ = dir.sync_all();
            }
        }
        let size = fs::metadata(&final_path)
            .map_err(|err| VaultError::Persistence(err.to_string()))?
            .len();
        Ok((digest.clone(), size, Self::storage_reference(digest)))
    }

    /// Read blob bytes (caller decrypts if needed).
    ///
    /// # Errors
    /// Returns not-found or path errors. Rejects symlink escapes.
    pub fn read_blob(&self, digest: &Sha256Hex) -> Result<Vec<u8>, VaultError> {
        let path = self.blob_path(digest)?;
        reject_symlink_escape(&self.root, &path)?;
        ensure_inside_root(&self.root, &path)?;
        if !path.is_file() {
            return Err(VaultError::NotFound(format!("blob {}", digest.as_str())));
        }
        fs::read(&path).map_err(|err| VaultError::Persistence(err.to_string()))
    }

    /// Open a streaming path for verification (after safety checks).
    ///
    /// # Errors
    /// Returns not-found or path errors.
    pub fn verified_blob_path(&self, digest: &Sha256Hex) -> Result<PathBuf, VaultError> {
        let path = self.blob_path(digest)?;
        reject_symlink_escape(&self.root, &path)?;
        ensure_inside_root(&self.root, &path)?;
        if !path.is_file() {
            return Err(VaultError::NotFound(format!("blob {}", digest.as_str())));
        }
        Ok(path)
    }

    /// Move incomplete content into quarantine for review.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn quarantine_file(&self, source: &Path, name: &str) -> Result<PathBuf, VaultError> {
        let dest = self.quarantine.join(name);
        ensure_inside_root(&self.root, &dest)?;
        fs::create_dir_all(&self.quarantine)
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        fs::rename(source, &dest).map_err(|err| VaultError::Persistence(err.to_string()))?;
        apply_sensitive_permissions(&dest)?;
        Ok(dest)
    }

    /// Remove leftover temporary files matching incomplete ingest pattern.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_temporary(&self) -> Result<Vec<PathBuf>, VaultError> {
        let mut out = Vec::new();
        if !self.temporary.exists() {
            return Ok(out);
        }
        for entry in
            fs::read_dir(&self.temporary).map_err(|err| VaultError::Persistence(err.to_string()))?
        {
            let entry = entry.map_err(|err| VaultError::Persistence(err.to_string()))?;
            out.push(entry.path());
        }
        Ok(out)
    }

    /// Borrow vault root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn stores_cas_layout_and_rejects_overwrite_semantics() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path().join("vault"));
        store.initialize().unwrap();
        let (d1, size, refer) = store.store_new_bytes(b"abc", None, Some(3), None).unwrap();
        assert_eq!(size, 3);
        assert!(refer.starts_with("blobs/"));
        assert!(store.exists(&d1).unwrap());
        let (d2, _, _) = store
            .store_new_bytes(b"abc", Some(&d1), Some(3), None)
            .unwrap();
        assert_eq!(d1, d2);
        assert_eq!(store.count_blobs().unwrap(), 1);
    }
}
