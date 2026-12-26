//! Path traversal, absolute-path, and symlink escape prevention.

use crate::error::VaultError;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Normalize separators and reject unsafe path components for vault-relative paths.
///
/// # Errors
/// Returns [`VaultError::UnsafePath`] for absolute paths, parent traversal, or empty paths.
pub fn normalize_relative(input: &str) -> Result<PathBuf, VaultError> {
    let normalized = input.replace('\\', "/");
    if normalized.is_empty() {
        return Err(VaultError::UnsafePath("empty path".into()));
    }
    let path = Path::new(&normalized);
    if path.is_absolute() {
        return Err(VaultError::UnsafePath(
            "absolute storage paths are rejected".into(),
        ));
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                if text == ".." || text.contains('\0') {
                    return Err(VaultError::UnsafePath(format!(
                        "illegal path component: {text}"
                    )));
                }
                out.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(VaultError::UnsafePath(
                    "parent directory traversal rejected".into(),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::UnsafePath(
                    "absolute or prefixed paths rejected".into(),
                ));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(VaultError::UnsafePath("empty normalized path".into()));
    }
    Ok(out)
}

/// Resolve `candidate` under `root`, ensuring the result stays inside `root`.
///
/// Does not follow symlinks when checking containment of the final path's parent chain.
///
/// # Errors
/// Returns [`VaultError::UnsafePath`] on escape attempts.
pub fn resolve_under_root(root: &Path, relative: &Path) -> Result<PathBuf, VaultError> {
    let root_canon = canonicalize_existing(root).or_else(|_| {
        // Root may not exist yet during initialize; use absolute cleaned path.
        fs::canonicalize(root).or_else(|_| {
            let abs = if root.is_absolute() {
                root.to_path_buf()
            } else {
                std::env::current_dir()
                    .map_err(|err| VaultError::Persistence(err.to_string()))?
                    .join(root)
            };
            Ok::<PathBuf, VaultError>(abs)
        })
    })?;

    let joined = root_canon.join(relative);
    // Ensure no `..` remains after join.
    let mut cleaned = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Normal(part) => cleaned.push(part),
            Component::RootDir => cleaned.push(Component::RootDir.as_os_str()),
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cleaned.pop() {
                    return Err(VaultError::UnsafePath(
                        "path escapes vault root via parent".into(),
                    ));
                }
            }
        }
    }

    if !cleaned.starts_with(&root_canon) {
        return Err(VaultError::UnsafePath(
            "resolved path escapes vault root".into(),
        ));
    }
    Ok(cleaned)
}

/// Canonicalize an existing path and reject if it is a symlink escape relative to root.
///
/// # Errors
/// Returns path safety or I/O errors.
pub fn ensure_inside_root(root: &Path, path: &Path) -> Result<PathBuf, VaultError> {
    let root_canon = canonicalize_existing(root)?;
    if path.exists() {
        reject_symlink_escape(root, path)?;
        let path_canon = canonicalize_existing(path)?;
        if !path_canon.starts_with(&root_canon) {
            return Err(VaultError::UnsafePath(
                "symlink or path escapes vault root".into(),
            ));
        }
        return Ok(path_canon);
    }
    // Path does not exist yet: validate parent chain.
    if let Some(parent) = path.parent() {
        if parent.exists() {
            reject_symlink_escape(root, parent)?;
            let parent_canon = canonicalize_existing(parent)?;
            if !parent_canon.starts_with(&root_canon) {
                return Err(VaultError::UnsafePath(
                    "parent path escapes vault root".into(),
                ));
            }
        }
    }
    resolve_under_root(root, path.strip_prefix(root).unwrap_or(path))
}

/// Reject any symlink in the path that points outside `root`.
///
/// # Errors
/// Returns [`VaultError::UnsafePath`] when a symlink would escape.
pub fn reject_symlink_escape(root: &Path, path: &Path) -> Result<(), VaultError> {
    let root_canon = canonicalize_existing(root)?;
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if current.exists() {
            let meta = fs::symlink_metadata(&current)
                .map_err(|err| VaultError::Persistence(err.to_string()))?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&current)
                    .map_err(|err| VaultError::Persistence(err.to_string()))?;
                let resolved = if target.is_absolute() {
                    target
                } else {
                    current
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(target)
                };
                // Target may not fully exist; still check prefix intent.
                let resolved_canon =
                    canonicalize_existing(&resolved).or(Ok::<PathBuf, VaultError>(resolved))?;
                if !resolved_canon.starts_with(&root_canon)
                    && !resolve_under_root(root, Path::new("."))
                        .ok()
                        .is_some_and(|r| resolved_canon.starts_with(r))
                {
                    // If we can canonicalize and it's outside root, reject.
                    if let Ok(full) = fs::canonicalize(&current) {
                        if !full.starts_with(&root_canon) {
                            return Err(VaultError::UnsafePath("symlink escape rejected".into()));
                        }
                    } else {
                        return Err(VaultError::UnsafePath(
                            "unresolvable symlink rejected".into(),
                        ));
                    }
                }
                let full = fs::canonicalize(&current)
                    .map_err(|err| VaultError::UnsafePath(err.to_string()))?;
                if !full.starts_with(&root_canon) {
                    return Err(VaultError::UnsafePath("symlink escape rejected".into()));
                }
            }
        }
    }
    Ok(())
}

fn canonicalize_existing(path: &Path) -> Result<PathBuf, VaultError> {
    fs::canonicalize(path).map_err(|err| VaultError::Persistence(err.to_string()))
}

/// Apply restrictive permissions on Unix for sensitive vault directories/files.
///
/// # Errors
/// Returns persistence errors when chmod fails.
#[cfg(unix)]
pub fn apply_sensitive_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).map_err(|err| VaultError::Persistence(err.to_string()))?;
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    let perms = fs::Permissions::from_mode(mode);
    fs::set_permissions(path, perms).map_err(|err| VaultError::Persistence(err.to_string()))?;
    Ok(())
}

/// No-op permission helper on non-Unix platforms.
///
/// # Errors
/// Never fails on non-Unix.
#[cfg(not(unix))]
pub fn apply_sensitive_permissions(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rejects_traversal_and_absolute() {
        assert!(normalize_relative("../etc/passwd").is_err());
        assert!(normalize_relative("/etc/passwd").is_err());
        assert!(normalize_relative("a/../../b").is_err());
        assert_eq!(
            normalize_relative("blobs/ab/cd/hash").unwrap(),
            PathBuf::from("blobs/ab/cd/hash")
        );
    }

    #[test]
    fn rejects_symlink_escape() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("vault");
        fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        let link = root.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(reject_symlink_escape(&root, &link).is_err());
    }
}
