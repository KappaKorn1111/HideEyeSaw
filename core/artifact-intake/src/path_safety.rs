//! Path normalization and documented ignore rules.
//!
//! Filesystem access itself goes through [`crate::source`].

use crate::error::{IntakeError, QuarantineReason};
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
    if normalized.starts_with('/') {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            "absolute or UNC path rejected",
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
        assert!(normalize_relative(r"\\server\share").is_err());
        assert!(normalize_relative("a\0b").is_err());
        assert!(normalize_relative("a/../../b").is_err());
        assert_eq!(normalize_relative("a/b/c").unwrap(), "a/b/c");
    }
}
