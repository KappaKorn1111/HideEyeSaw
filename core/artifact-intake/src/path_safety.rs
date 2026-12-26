//! Path traversal, symlink, and special-file protections for intake.
//!
//! # Descriptor-relative traversal note
//!
//! The workspace forbids `unsafe_code`, so this crate cannot call `openat(2)`
//! directly. On Unix we approximate descriptor-relative, race-resistant walks by:
//! 1. Opening directories with `O_DIRECTORY | O_NOFOLLOW` via safe `OpenOptionsExt`
//! 2. Classifying children with `symlink_metadata` (no follow)
//! 3. Opening files with `O_NOFOLLOW` and revalidating type after open
//! 4. Re-checking containment under the authorized root before each open
//!
//! Non-Unix builds use the same path + `symlink_metadata` fallback without
//! `O_NOFOLLOW` flags (preflight still rejects symlinks).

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
    if normalized.starts_with("//") {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "UNC path rejected",
        ));
    }
    if normalized.starts_with('/') {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "absolute path rejected",
        ));
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "drive-letter path rejected",
        ));
    }
    let path = Path::new(&normalized);
    let mut out = PathBuf::new();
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
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root_canon.join(candidate)
    };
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
    Ok((file, post.len()))
}

/// Read a regular file with nofollow semantics (never follows symlinks on Unix).
///
/// # Errors
/// Returns quarantine or persistence errors.
pub fn read_regular_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, IntakeError> {
    let (mut file, size) = open_regular_nofollow(path)?;
    if size > max_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "file exceeds max_file_size_bytes during nofollow read",
            "max_file_size_bytes",
        ));
    }
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut buf)
        .map_err(|err| IntakeError::Persistence(format!("nofollow read failed: {err}")))?;
    Ok(buf)
}

/// Hash a regular file with nofollow open (never follows symlinks on Unix).
///
/// # Errors
/// Returns quarantine or persistence errors.
pub fn sha256_regular_nofollow(path: &Path, max_bytes: u64) -> Result<(String, u64), IntakeError> {
    let (mut file, _size) = open_regular_nofollow(path)?;
    crate::hash::sha256_reader(&mut file, max_bytes).map_err(|err| {
        if err.contains("max_file_size") {
            IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                err,
                "max_file_size_bytes",
            )
        } else {
            IntakeError::quarantine(QuarantineReason::HashFailure, err)
        }
    })
}

#[cfg(unix)]
fn open_nofollow_inner(path: &Path) -> Result<fs::File, IntakeError> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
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
    fs::File::open(path).map_err(|err| IntakeError::Persistence(format!("open failed: {err}")))
}

#[cfg(unix)]
fn open_directory_nofollow(path: &Path) -> Result<fs::File, IntakeError> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                IntakeError::quarantine(
                    QuarantineReason::UnsafeSymlink,
                    format!("O_NOFOLLOW directory open rejected symlink: {err}"),
                )
            } else if err.kind() == std::io::ErrorKind::PermissionDenied {
                IntakeError::quarantine(
                    QuarantineReason::UnauthorizedSource,
                    format!(
                        "permission failure opening directory {}: {err}",
                        path.display()
                    ),
                )
            } else {
                IntakeError::Persistence(format!("open directory failed: {err}"))
            }
        })
}

#[cfg(not(unix))]
fn open_directory_nofollow(path: &Path) -> Result<fs::File, IntakeError> {
    fs::File::open(path).map_err(|err| IntakeError::Persistence(format!("open directory: {err}")))
}

/// Directory handle used for race-resistant traversal (path + nofollow open).
///
/// Holds the canonical path and an open directory file (Unix: `O_DIRECTORY|O_NOFOLLOW`).
/// Child operations revalidate via `symlink_metadata` + nofollow opens rather than
/// raw `openat` (blocked by workspace `forbid(unsafe_code)`).
pub struct DirFd {
    path: PathBuf,
    #[allow(dead_code)]
    file: fs::File,
}

impl DirFd {
    /// Open a directory with nofollow semantics.
    ///
    /// # Errors
    /// Returns quarantine/persistence errors.
    pub fn open(path: &Path) -> Result<Self, IntakeError> {
        let kind = object_kind(path)?;
        if kind == FsObjectKind::Symlink {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                "directory open rejected symlink",
            ));
        }
        if kind != FsObjectKind::Dir {
            return Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                "expected directory for DirFd::open",
            ));
        }
        let file = open_directory_nofollow(path)?;
        let canon = fs::canonicalize(path)
            .map_err(|err| IntakeError::Persistence(format!("canonicalize dir: {err}")))?;
        Ok(Self { path: canon, file })
    }

    /// Read directory entry names (caller sorts).
    ///
    /// # Errors
    /// Returns persistence / permission errors.
    pub fn read_names(&self) -> Result<Vec<String>, IntakeError> {
        let mut names = Vec::new();
        let rd = fs::read_dir(&self.path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                IntakeError::quarantine(
                    QuarantineReason::UnauthorizedSource,
                    format!("permission failure reading {}", self.path.display()),
                )
            } else {
                IntakeError::Persistence(format!("read_dir failed: {err}"))
            }
        })?;
        for entry in rd {
            let entry =
                entry.map_err(|err| IntakeError::Persistence(format!("dir entry: {err}")))?;
            // Re-check the directory handle path is still a directory (type-change defense).
            let kind = object_kind(&self.path)?;
            if kind != FsObjectKind::Dir {
                return Err(IntakeError::quarantine(
                    QuarantineReason::SpecialFile,
                    "directory type changed during intake (TOCTOU)",
                ));
            }
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    /// Open a child directory relative to this directory.
    ///
    /// # Errors
    /// Returns quarantine/persistence errors.
    pub fn open_subdir(&self, name: &str) -> Result<Self, IntakeError> {
        validate_child_name(name)?;
        let child = self.path.join(name);
        Self::open(&child)
    }

    /// Open a child regular file relative to this directory.
    ///
    /// # Errors
    /// Returns quarantine/persistence errors.
    pub fn open_file(&self, name: &str) -> Result<(fs::File, u64, FsObjectKind), IntakeError> {
        validate_child_name(name)?;
        let child = self.path.join(name);
        let kind = object_kind(&child)?;
        match kind {
            FsObjectKind::Symlink => Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                format!("symlink rejected (nofollow): {name}"),
            )),
            FsObjectKind::Special => Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                format!("special/device file rejected: {name}"),
            )),
            FsObjectKind::Dir => Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                format!("expected file, found directory: {name}"),
            )),
            FsObjectKind::File => {
                let (file, size) = open_regular_nofollow(&child)?;
                Ok((file, size, FsObjectKind::File))
            }
        }
    }

    /// Classify a child without following it.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn child_kind(&self, name: &str) -> Result<FsObjectKind, IntakeError> {
        validate_child_name(name)?;
        object_kind(&self.path.join(name))
    }

    /// Read symlink target text without following.
    ///
    /// # Errors
    /// Returns quarantine/persistence errors.
    pub fn read_link_child(&self, name: &str) -> Result<PathBuf, IntakeError> {
        validate_child_name(name)?;
        fs::read_link(self.path.join(name)).map_err(|err| {
            IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                format!("broken or unreadable symlink {name}: {err}"),
            )
        })
    }

    /// Absolute path for this directory handle.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn validate_child_name(name: &str) -> Result<(), IntakeError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "illegal directory child name",
        ));
    }
    if name == "." || name == ".." {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "refusing . or .. directory child",
        ));
    }
    Ok(())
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

/// Traversal mode label recorded in manifests.
#[must_use]
pub const fn traversal_mode_label() -> &'static str {
    #[cfg(unix)]
    {
        "nofollow_opendir_revalidate"
    }
    #[cfg(not(unix))]
    {
        "path_nofollow_revalidate_fallback"
    }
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
        assert!(normalize_relative("//server/share").is_err());
        assert_eq!(normalize_relative("a/b/c").unwrap(), "a/b/c");
    }
}
