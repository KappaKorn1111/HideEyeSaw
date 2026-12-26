//! Path traversal, symlink, and special-file protections for intake.

use crate::error::{IntakeError, QuarantineReason};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Normalize separators and reject unsafe relative path components.
///
/// # Errors
/// Returns [`IntakeError::UnsafePath`] for absolute, traversal, null, drive, or UNC paths.
pub fn normalize_relative(input: &str) -> Result<String, IntakeError> {
    if input.is_empty() {
        return Err(IntakeError::UnsafePath("empty path".into()));
    }
    if input.contains('\0') {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "null byte in path",
        ));
    }
    let normalized = input.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with("//") {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "absolute path rejected",
        ));
    }
    // Windows drive-letter and UNC
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "drive-letter path rejected",
        ));
    }
    if normalized.starts_with("//") || normalized.starts_with("\\\\") {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "UNC path rejected",
        ));
    }
    let path = Path::new(&normalized);
    let mut out = PathBuf::new();
    let mut depth = 0_u32;
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                if text == ".." || text.contains('\0') {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::PathTraversal,
                        format!("illegal path component: {text}"),
                    ));
                }
                out.push(part);
                depth = depth.saturating_add(1);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::PathTraversal,
                    "parent directory traversal rejected",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::PathTraversal,
                    "absolute or prefixed paths rejected",
                ));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(IntakeError::UnsafePath("empty normalized path".into()));
    }
    let _ = depth;
    Ok(out.to_string_lossy().replace('\\', "/"))
}

/// Count path depth after normalization.
#[must_use]
pub fn path_depth(normalized: &str) -> u32 {
    if normalized.is_empty() {
        return 0;
    }
    u32::try_from(normalized.split('/').filter(|p| !p.is_empty()).count()).unwrap_or(u32::MAX)
}

/// Ensure `candidate` resolves under `root` without following symlinks for the check.
///
/// # Errors
/// Returns quarantine errors on escape.
pub fn ensure_under_root(root: &Path, candidate: &Path) -> Result<PathBuf, IntakeError> {
    let root_canon = fs::canonicalize(root).map_err(|err| {
        IntakeError::Persistence(format!("cannot canonicalize authorized root: {err}"))
    })?;
    if candidate.exists() {
        let meta = fs::symlink_metadata(candidate)
            .map_err(|err| IntakeError::Persistence(format!("symlink_metadata failed: {err}")))?;
        if meta.file_type().is_symlink() {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                "symlink rejected by default during containment check",
            ));
        }
        let cand_canon = fs::canonicalize(candidate).map_err(|err| {
            IntakeError::Persistence(format!("cannot canonicalize candidate: {err}"))
        })?;
        if !cand_canon.starts_with(&root_canon) {
            return Err(IntakeError::quarantine(
                QuarantineReason::PathTraversal,
                "path escapes authorized root",
            ));
        }
        return Ok(cand_canon);
    }
    // Non-existent: clean join and prefix-check.
    let joined = root_canon.join(candidate);
    let mut cleaned = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Normal(part) => cleaned.push(part),
            Component::RootDir => cleaned.push(Component::RootDir.as_os_str()),
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cleaned.pop() {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::PathTraversal,
                        "path escapes via parent",
                    ));
                }
            }
        }
    }
    if !cleaned.starts_with(&root_canon) {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "resolved path escapes authorized root",
        ));
    }
    Ok(cleaned)
}

/// Classify a filesystem object without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsObjectKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
    /// Device, fifo, socket, or other special.
    Special,
}

/// Inspect object kind via `symlink_metadata` (no follow).
///
/// # Errors
/// Returns persistence errors.
pub fn object_kind(path: &Path) -> Result<FsObjectKind, IntakeError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| IntakeError::Persistence(format!("symlink_metadata: {err}")))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        Ok(FsObjectKind::Symlink)
    } else if ft.is_file() {
        Ok(FsObjectKind::File)
    } else if ft.is_dir() {
        Ok(FsObjectKind::Dir)
    } else {
        Ok(FsObjectKind::Special)
    }
}

/// Open a regular file without following symlinks where the platform supports it.
///
/// Revalidates that the opened object is still a regular file (TOCTOU resistance).
///
/// # Errors
/// Returns quarantine or persistence errors.
pub fn open_regular_nofollow(path: &Path) -> Result<(fs::File, u64), IntakeError> {
    let pre = fs::symlink_metadata(path)
        .map_err(|err| IntakeError::Persistence(format!("preflight metadata: {err}")))?;
    let pre_ft = pre.file_type();
    if pre_ft.is_symlink() {
        return Err(IntakeError::quarantine(
            QuarantineReason::UnsafeSymlink,
            "symlink rejected (nofollow open)",
        ));
    }
    if !pre_ft.is_file() {
        return Err(IntakeError::quarantine(
            QuarantineReason::SpecialFile,
            "not a regular file",
        ));
    }
    let file = open_nofollow_inner(path)?;
    let post = file
        .metadata()
        .map_err(|err| IntakeError::Persistence(format!("post-open metadata: {err}")))?;
    if !post.is_file() {
        return Err(IntakeError::quarantine(
            QuarantineReason::SpecialFile,
            "object type changed during intake (TOCTOU)",
        ));
    }
    if post.len() != pre.len() {
        // Size change is suspicious but not always malicious; record via error only when
        // type also changed. Here we accept measured post size as authoritative.
    }
    Ok((file, post.len()))
}

#[cfg(unix)]
fn open_nofollow_inner(path: &Path) -> Result<fs::File, IntakeError> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            let kind = err.kind();
            if kind == std::io::ErrorKind::Other || err.raw_os_error() == Some(libc::ELOOP) {
                IntakeError::quarantine(
                    QuarantineReason::UnsafeSymlink,
                    format!("O_NOFOLLOW open rejected symlink or loop: {err}"),
                )
            } else {
                IntakeError::Persistence(format!("open failed: {err}"))
            }
        })
}

#[cfg(not(unix))]
fn open_nofollow_inner(path: &Path) -> Result<fs::File, IntakeError> {
    // Best-effort: preflight already rejected symlinks via symlink_metadata.
    fs::File::open(path).map_err(|err| IntakeError::Persistence(format!("open failed: {err}")))
}

/// Documented temporary-file ignore rules for directory intake.
#[must_use]
pub fn is_ignored_temporary(name: &str) -> Option<&'static str> {
    if name.ends_with('~') {
        return Some("editor_backup_tilde");
    }
    if name.starts_with(".#") {
        return Some("emacs_lock");
    }
    if name.starts_with('.') && name.ends_with(".swp") {
        return Some("vim_swap");
    }
    if name == ".DS_Store" {
        return Some("macos_ds_store");
    }
    if name == "Thumbs.db" {
        return Some("windows_thumbs_db");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_absolute_unc_drive() {
        assert!(normalize_relative("../x").is_err());
        assert!(normalize_relative("/etc/passwd").is_err());
        assert!(normalize_relative("C:/Windows").is_err());
        assert!(normalize_relative("a/../../b").is_err());
        assert_eq!(normalize_relative("a/b/c").unwrap(), "a/b/c");
    }
}
