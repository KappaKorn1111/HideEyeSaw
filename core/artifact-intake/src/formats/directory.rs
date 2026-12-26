//! Directory enumeration: no symlink following, deterministic order, limits first.
//!
//! The tree is enumerated and checked against its limits before any content is read, so a
//! tree that breaks a limit never has children stored. Each file is then reopened from the
//! authorized root and must still match the identity seen here.

use super::ParseContext;
use crate::error::{IntakeError, QuarantineReason};
use crate::path_safety::is_ignored_temporary;
use crate::source::{AuthorizedRoot, FsObjectKind, Identity};
use std::path::{Path, PathBuf};

/// One object found under the requested directory.
#[derive(Debug)]
pub struct TreeEntry {
    /// Path from the authorized root, for reopening.
    pub root_relative: PathBuf,
    /// Path from the requested directory, with `/` separators.
    pub relative: String,
    /// Identity at enumeration; `None` when it could not be inspected.
    pub identity: Option<Identity>,
    /// Why the object is not accepted, when it is not.
    pub refusal: Option<IntakeError>,
    /// Documented ignore rule that matched.
    pub ignored: Option<&'static str>,
}

/// Enumerate a directory tree under its limits, sorted by relative path.
///
/// # Errors
/// Returns errors that apply to the whole tree. Problems with a single object are recorded
/// on its entry.
pub fn enumerate(
    root: &AuthorizedRoot,
    start: &Path,
    ctx: &ParseContext<'_>,
) -> Result<Vec<TreeEntry>, IntakeError> {
    let identity = root.identity(start)?;
    match identity.kind {
        FsObjectKind::Dir => {}
        FsObjectKind::Symlink => {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                root.describe_symlink(start),
            ))
        }
        _ => {
            return Err(IntakeError::Malformed(
                "source_type directory requires a directory".into(),
            ))
        }
    }
    let mut walk = Walk {
        root,
        ctx,
        entries: Vec::new(),
        files: 0,
        bytes: 0,
    };
    walk.visit(start, "", 0)?;
    let mut entries = walk.entries;
    entries.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(entries)
}

struct Walk<'a> {
    root: &'a AuthorizedRoot,
    ctx: &'a ParseContext<'a>,
    entries: Vec<TreeEntry>,
    files: u32,
    bytes: u64,
}

impl Walk<'_> {
    fn visit(&mut self, dir: &Path, prefix: &str, depth: u32) -> Result<(), IntakeError> {
        let limits = self.ctx.limits;
        if depth > limits.max_directory_recursion_depth {
            return Err(limit(
                QuarantineReason::RecursionLimitExceeded,
                "max_directory_recursion_depth",
            ));
        }
        for name in self.root.list(dir, limits.max_manifest_entry_count)? {
            self.ctx.guard.check_time()?;
            let text = name.to_string_lossy();
            let relative = format!("{prefix}{text}");
            let root_relative = dir.join(&name);
            let mut entry = TreeEntry {
                identity: None,
                refusal: None,
                ignored: None,
                root_relative,
                relative,
            };
            match self.root.identity(&entry.root_relative) {
                Ok(identity) => entry.identity = Some(identity),
                Err(err) => entry.refusal = Some(err),
            }
            let kind = entry.identity.map(|identity| identity.kind);
            if entry.refusal.is_none() {
                entry.refusal = self.refuse(&entry, name.to_str());
            }
            if entry.refusal.is_none() && kind == Some(FsObjectKind::File) {
                entry.ignored = is_ignored_temporary(&text);
            }
            if entry.refusal.is_none() && entry.ignored.is_none() {
                match (kind, entry.identity) {
                    (Some(FsObjectKind::File), Some(identity)) => self.count_file(identity.size)?,
                    (Some(FsObjectKind::Dir), _) => {
                        let prefix = format!("{}/", entry.relative);
                        match self.visit(&entry.root_relative, &prefix, depth + 1) {
                            Err(err) if is_unreadable(&err) => entry.refusal = Some(err),
                            other => other?,
                        }
                    }
                    _ => {}
                }
            }
            self.ctx
                .guard
                .charge_memory(256 + 2 * entry.relative.len() as u64)?;
            self.entries.push(entry);
            if self.entries.len() > limits.max_manifest_entry_count as usize {
                return Err(limit(
                    QuarantineReason::EntryLimitExceeded,
                    "max_manifest_entry_count",
                ));
            }
        }
        Ok(())
    }

    fn refuse(&self, entry: &TreeEntry, name: Option<&str>) -> Option<IntakeError> {
        let Some(name) = name else {
            return Some(IntakeError::quarantine(
                QuarantineReason::InvalidEncoding,
                "file name is not valid UTF-8",
            ));
        };
        // Written with `/` separators, such a name would claim a different location.
        if name.contains('\\') {
            return Some(IntakeError::quarantine(
                QuarantineReason::PathTraversal,
                "file name contains a path separator",
            ));
        }
        match entry.identity?.kind {
            FsObjectKind::Symlink => Some(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                self.root.describe_symlink(&entry.root_relative),
            )),
            FsObjectKind::Special => Some(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                "device or special file rejected",
            )),
            FsObjectKind::File | FsObjectKind::Dir => None,
        }
    }

    fn count_file(&mut self, size: u64) -> Result<(), IntakeError> {
        self.files += 1;
        if self.files > self.ctx.limits.max_directory_file_count {
            return Err(limit(
                QuarantineReason::EntryLimitExceeded,
                "max_directory_file_count",
            ));
        }
        self.bytes = self.bytes.saturating_add(size);
        if self.bytes > self.ctx.limits.max_total_intake_size_bytes {
            return Err(limit(
                QuarantineReason::SizeLimitExceeded,
                "max_total_intake_size_bytes",
            ));
        }
        Ok(())
    }
}

/// Access problems belong to one directory; limit errors belong to the whole tree.
fn is_unreadable(err: &IntakeError) -> bool {
    matches!(
        err,
        IntakeError::Quarantined {
            reason: QuarantineReason::UnauthorizedSource | QuarantineReason::UnsafeSymlink,
            ..
        }
    )
}

fn limit(reason: QuarantineReason, rule: &str) -> IntakeError {
    IntakeError::quarantine_rule(reason, format!("directory exceeds {rule}"), rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::ResourceGuard;
    use crate::limits::IntakeLimits;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// Enumerate a one-file tree, apply `change`, then read the file as intake would.
    fn read_after(change: impl FnOnce(&Path)) -> Result<Vec<u8>, IntakeError> {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        fs::create_dir_all(tree.join("sub")).unwrap();
        fs::write(tree.join("sub/a.json"), "{}").unwrap();
        fs::create_dir(dir.path().join("outside")).unwrap();
        fs::write(dir.path().join("outside/a.json"), "SECRET").unwrap();

        let limits = IntakeLimits::production();
        let guard = ResourceGuard::start(&limits);
        let ctx = ParseContext {
            limits: &limits,
            guard: &guard,
            temp_root: dir.path(),
        };
        let root = AuthorizedRoot::open(&tree).unwrap();
        let entries = enumerate(&root, Path::new(""), &ctx).unwrap();
        let entry = entries.iter().find(|e| e.relative == "sub/a.json").unwrap();
        change(dir.path());
        root.read_file(&entry.root_relative, entry.identity, 1 << 20)
    }

    fn reason(result: Result<Vec<u8>, IntakeError>) -> QuarantineReason {
        result.unwrap_err().quarantine_reason().unwrap()
    }

    #[test]
    fn unchanged_file_is_read() {
        assert_eq!(read_after(|_| {}).unwrap(), b"{}");
    }

    #[test]
    fn file_replaced_by_symlink_after_the_check_is_not_followed() {
        let result = read_after(|base| {
            fs::remove_file(base.join("tree/sub/a.json")).unwrap();
            symlink(base.join("outside/a.json"), base.join("tree/sub/a.json")).unwrap();
        });
        assert_eq!(reason(result), QuarantineReason::IntegrityFailure);
    }

    #[test]
    fn parent_directory_replaced_by_symlink_is_not_followed() {
        let result = read_after(|base| {
            fs::rename(base.join("tree/sub"), base.join("tree/old")).unwrap();
            symlink(base.join("outside"), base.join("tree/sub")).unwrap();
        });
        assert_eq!(reason(result), QuarantineReason::UnsafeSymlink);
    }

    #[test]
    fn file_type_change_is_rejected() {
        let result = read_after(|base| {
            fs::remove_file(base.join("tree/sub/a.json")).unwrap();
            fs::create_dir(base.join("tree/sub/a.json")).unwrap();
        });
        assert_eq!(reason(result), QuarantineReason::IntegrityFailure);
    }

    #[test]
    fn content_changed_after_enumeration_is_rejected() {
        let result = read_after(|base| {
            fs::write(base.join("tree/sub/a.json"), r#"{"later":1}"#).unwrap();
        });
        assert_eq!(reason(result), QuarantineReason::IntegrityFailure);
    }

    #[test]
    fn same_size_replacement_is_rejected() {
        let result = read_after(|base| {
            fs::write(base.join("tree/new"), "[]").unwrap();
            fs::rename(base.join("tree/new"), base.join("tree/sub/a.json")).unwrap();
        });
        assert_eq!(reason(result), QuarantineReason::IntegrityFailure);
    }
}
