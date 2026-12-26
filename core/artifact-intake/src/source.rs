//! Descriptor-relative, no-follow access to files under an authorized root.
//!
//! Every path component is opened relative to its parent's descriptor with `O_NOFOLLOW`,
//! so replacing any part of the path after a check cannot redirect a read.

use crate::error::{IntakeError, QuarantineReason};
use rustix::fd::OwnedFd;
use rustix::fs::{openat, statat, AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Kind of filesystem object, determined without following links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsObjectKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
    /// Device, FIFO, socket, or other special object.
    Special,
}

impl FsObjectKind {
    /// Manifest label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "directory",
            Self::Symlink => "symlink",
            Self::Special => "special",
        }
    }
}

/// What identifies an object and its content state between two looks at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// Object kind.
    pub kind: FsObjectKind,
    /// Size in bytes.
    pub size: u64,
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Identity {
    // Field widths differ between platforms.
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(stat: &Stat) -> Self {
        Self {
            kind: match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => FsObjectKind::File,
                FileType::Directory => FsObjectKind::Dir,
                FileType::Symlink => FsObjectKind::Symlink,
                _ => FsObjectKind::Special,
            },
            size: stat.st_size as u64,
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
            modified: (stat.st_mtime as i64, stat.st_mtime_nsec as i64),
            changed: (stat.st_ctime as i64, stat.st_ctime_nsec as i64),
        }
    }
}

/// An authorized root directory held open for descriptor-relative access.
#[derive(Debug)]
pub struct AuthorizedRoot {
    fd: OwnedFd,
    given: PathBuf,
    canonical: PathBuf,
}

impl AuthorizedRoot {
    /// Resolve and open an authorized root.
    ///
    /// # Errors
    /// Returns [`IntakeError::Unauthorized`] when it is not an accessible directory.
    pub fn open(root: &Path) -> Result<Self, IntakeError> {
        let invalid = |err: std::io::Error| {
            IntakeError::Unauthorized(format!("authorized_root is not usable: {err}"))
        };
        let canonical = fs::canonicalize(root).map_err(invalid)?;
        let fd = rustix::fs::open(&canonical, dir_flags(), Mode::empty())
            .map_err(|err| invalid(err.into()))?;
        Ok(Self {
            fd,
            given: root.to_path_buf(),
            canonical,
        })
    }

    /// Express `candidate` relative to this root. Relative input is taken as root-relative.
    ///
    /// # Errors
    /// Returns `path_traversal` for `..` components and paths outside the root.
    pub fn relative(&self, candidate: &Path) -> Result<PathBuf, IntakeError> {
        let escape = |detail: &str| {
            IntakeError::quarantine(QuarantineReason::PathTraversal, detail.to_string())
        };
        if candidate.as_os_str().as_bytes().contains(&0) {
            return Err(escape("null byte in path"));
        }
        if candidate.components().any(|c| c == Component::ParentDir) {
            return Err(escape("parent directory traversal rejected"));
        }
        let relative = if candidate.is_absolute() {
            candidate
                .strip_prefix(&self.canonical)
                .or_else(|_| candidate.strip_prefix(&self.given))
                .map_err(|_| escape("path is outside the authorized root"))?
        } else {
            candidate
        };
        Ok(relative
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .collect())
    }

    /// Identity of an object, without following a final symlink.
    ///
    /// # Errors
    /// Returns access or I/O errors.
    pub fn identity(&self, relative: &Path) -> Result<Identity, IntakeError> {
        let Some(name) = relative.file_name() else {
            let stat = rustix::fs::fstat(&self.fd).map_err(|err| access_error(err, relative))?;
            return Ok(Identity::from_stat(&stat));
        };
        let parent = self.open_dir(relative.parent().unwrap_or(Path::new("")))?;
        statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| Identity::from_stat(&stat))
            .map_err(|err| access_error(err, relative))
    }

    fn open_dir(&self, relative: &Path) -> Result<OwnedFd, IntakeError> {
        let mut fd = openat(&self.fd, ".", dir_flags(), Mode::empty())
            .map_err(|err| access_error(err, relative))?;
        for part in relative {
            fd = openat(&fd, part, dir_flags(), Mode::empty())
                .map_err(|err| access_error(err, relative))?;
        }
        Ok(fd)
    }

    /// Entry names of a directory in byte order.
    ///
    /// # Errors
    /// Returns access errors, or `entry_limit_exceeded` past `max_entries`.
    pub fn list(&self, relative: &Path, max_entries: u32) -> Result<Vec<OsString>, IntakeError> {
        let fd = self.open_dir(relative)?;
        let mut names = Vec::new();
        for entry in Dir::read_from(&fd).map_err(|err| access_error(err, relative))? {
            let entry = entry.map_err(|err| access_error(err, relative))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if names.len() >= max_entries as usize {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::EntryLimitExceeded,
                    "directory listing exceeds max_manifest_entry_count",
                    "max_manifest_entry_count",
                ));
            }
            names.push(OsStr::from_bytes(name).to_os_string());
        }
        names.sort();
        Ok(names)
    }

    /// Read a regular file, refusing links, special files, and content that changes.
    ///
    /// `expected` is an identity seen earlier; anything different is rejected.
    ///
    /// # Errors
    /// Returns structured quarantine errors or I/O errors.
    pub fn read_file(
        &self,
        relative: &Path,
        expected: Option<Identity>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, IntakeError> {
        let before = self.identity(relative)?;
        match before.kind {
            FsObjectKind::File => {}
            kind if expected.is_some_and(|identity| identity.kind != kind) => {
                return Err(changed("object type changed during intake"))
            }
            FsObjectKind::Symlink => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::UnsafeSymlink,
                    "source is a symlink",
                ))
            }
            FsObjectKind::Dir => {
                return Err(IntakeError::Malformed(
                    "source is a directory; use source_type directory".into(),
                ))
            }
            FsObjectKind::Special => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::SpecialFile,
                    "source is a device or special file",
                ))
            }
        }
        if expected.is_some_and(|identity| identity != before) {
            return Err(changed("file changed during intake"));
        }
        if before.size > max_bytes {
            return Err(too_large());
        }

        let parent = self.open_dir(relative.parent().unwrap_or(Path::new("")))?;
        let name = relative.file_name().unwrap_or_default();
        // O_NONBLOCK keeps a FIFO swapped in after the check from blocking the open.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = openat(&parent, name, flags, Mode::empty())
            .map_err(|err| access_error(err, relative))?;
        let mut file = fs::File::from(fd);
        let check = |file: &fs::File| -> Result<(), IntakeError> {
            let stat = rustix::fs::fstat(file).map_err(|err| access_error(err, relative))?;
            if Identity::from_stat(&stat) == before {
                Ok(())
            } else {
                Err(changed("file changed during intake"))
            }
        };
        check(&file)?;
        let mut bytes = Vec::with_capacity(before.size as usize);
        Read::by_ref(&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| IntakeError::Persistence(format!("source read failed: {err}")))?;
        if bytes.len() as u64 > max_bytes {
            return Err(too_large());
        }
        check(&file)?;
        if bytes.len() as u64 != before.size {
            return Err(changed("file size does not match its content"));
        }
        Ok(bytes)
    }

    /// Describe a symlink's target without opening it.
    #[must_use]
    pub fn describe_symlink(&self, relative: &Path) -> &'static str {
        match fs::canonicalize(self.canonical.join(relative)) {
            Err(_) => "broken symlink rejected",
            Ok(target) if target.starts_with(&self.canonical) => "symlink rejected",
            Ok(_) => "symlink escaping the authorized root rejected",
        }
    }
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn too_large() -> IntakeError {
    IntakeError::quarantine_rule(
        QuarantineReason::SizeLimitExceeded,
        "file exceeds max_file_size_bytes",
        "max_file_size_bytes",
    )
}

fn changed(detail: &str) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::IntegrityFailure, detail)
}

fn access_error(err: Errno, relative: &Path) -> IntakeError {
    match err {
        // With O_DIRECTORY, Linux reports a symlinked component as ENOTDIR.
        Errno::LOOP | Errno::NOTDIR => IntakeError::quarantine(
            QuarantineReason::UnsafeSymlink,
            "path passes through a symlink or non-directory",
        ),
        Errno::ACCESS | Errno::PERM => IntakeError::quarantine(
            QuarantineReason::UnauthorizedSource,
            "permission denied reading source",
        ),
        other => IntakeError::Persistence(format!("{}: {other}", relative.display())),
    }
}
