//! Path traversal, symlink, and special-file protections for intake.
//!
//! # Traversal
//!
//! On Unix every filesystem object is reached with `openat(2)` relative to an
//! already-open directory descriptor and `O_NOFOLLOW`, starting at the authorized
//! root. Renaming a directory or swapping a component for a symlink after the
//! root is open therefore cannot redirect intake outside that root.
//!
//! Other platforms have no safe descriptor-relative API available here, so
//! [`DirFd`] falls back to joined paths that are checked with `symlink_metadata`
//! before and after each open. That narrows, but does not close, the race window;
//! [`traversal_mode_label`] records which mode produced a manifest.

use crate::error::{IntakeError, QuarantineReason};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const READ_CHUNK: usize = 64 * 1024;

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

/// Filesystem object classification that never follows symlinks.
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

/// Identity of a file's content at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContentStamp {
    size: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl ContentStamp {
    fn of(file: &fs::File) -> Result<Self, IntakeError> {
        let meta = file
            .metadata()
            .map_err(|err| IntakeError::Persistence(format!("descriptor metadata: {err}")))?;
        if !meta.is_file() {
            return Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                "opened object is not a regular file",
            ));
        }
        Ok(Self {
            size: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            changed: {
                use std::os::unix::fs::MetadataExt;
                (meta.ctime(), meta.ctime_nsec())
            },
        })
    }
}

/// A regular file held open by descriptor for a single, stable read.
#[derive(Debug)]
pub struct OpenedFile {
    file: fs::File,
    stamp: ContentStamp,
}

impl OpenedFile {
    fn new(file: fs::File) -> Result<Self, IntakeError> {
        let stamp = ContentStamp::of(&file)?;
        Ok(Self { file, stamp })
    }

    /// Size when the descriptor was opened.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.stamp.size
    }

    /// Stream the content through `on_chunk`, returning the byte count.
    ///
    /// # Errors
    /// Fails when `max_bytes` is exceeded, when `on_chunk` fails, or when the file
    /// was modified between open and end of read.
    pub fn read_stable(
        mut self,
        max_bytes: u64,
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), IntakeError>,
    ) -> Result<u64, IntakeError> {
        let mut buf = vec![0_u8; READ_CHUNK];
        let mut total = 0_u64;
        loop {
            let read = match self.file.read(&mut buf) {
                Ok(0) => break,
                Ok(read) => read,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(IntakeError::Persistence(format!("source read: {err}"))),
            };
            total = total.saturating_add(read as u64);
            if total > max_bytes {
                return Err(file_too_large());
            }
            on_chunk(&buf[..read])?;
        }
        if total != self.stamp.size || ContentStamp::of(&self.file)? != self.stamp {
            return Err(IntakeError::quarantine(
                QuarantineReason::IntegrityFailure,
                "source changed while it was being read",
            ));
        }
        Ok(total)
    }
}

/// Error for a source larger than `max_file_size_bytes`.
pub(crate) fn file_too_large() -> IntakeError {
    IntakeError::quarantine_rule(
        QuarantineReason::SizeLimitExceeded,
        "file exceeds max_file_size_bytes",
        "max_file_size_bytes",
    )
}

/// A source resolved to components beneath an open base directory.
pub struct ScopedSource {
    base: DirFd,
    components: Vec<String>,
}

impl ScopedSource {
    /// Resolve `source` beneath `authorized_root`, or beneath its own parent when
    /// no root applies.
    ///
    /// The final component is never resolved, so a symlinked source is seen as a
    /// symlink by [`Self::open_file`] and [`Self::open_dir`].
    ///
    /// # Errors
    /// Rejects sources outside the root before any source content is opened.
    pub fn resolve(authorized_root: Option<&Path>, source: &Path) -> Result<Self, IntakeError> {
        let resolved = match (source.parent(), source.file_name()) {
            (Some(parent), Some(leaf)) => {
                let parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                canonical(parent, "source parent")?.join(leaf)
            }
            _ => canonical(source, "source")?,
        };
        let base = match authorized_root {
            Some(root) => fs::canonicalize(root).map_err(|err| {
                IntakeError::Unauthorized(format!("authorized_root not resolvable: {err}"))
            })?,
            None => resolved.parent().unwrap_or(&resolved).to_path_buf(),
        };
        let relative = resolved.strip_prefix(&base).map_err(|_| {
            IntakeError::reject(
                QuarantineReason::PathTraversal,
                "source is outside the authorized root",
            )
        })?;
        let components = relative
            .components()
            .map(|part| utf8_name(part.as_os_str()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            base: DirFd::open(&base)?,
            components,
        })
    }

    /// Whether the source is the base directory itself.
    #[must_use]
    pub fn is_base(&self) -> bool {
        self.components.is_empty()
    }

    /// Open the source as a regular file.
    ///
    /// # Errors
    /// Rejects symlinks, special files, and directories.
    pub fn open_file(self) -> Result<OpenedFile, IntakeError> {
        let Some((leaf, parents)) = self.components.split_last() else {
            return Err(not_a_file());
        };
        let mut dir = self.base;
        for name in parents {
            dir = dir.open_subdir(name)?;
        }
        dir.open_file(leaf)
    }

    /// Open the source as a directory.
    ///
    /// # Errors
    /// Rejects symlinks and non-directories.
    pub fn open_dir(self) -> Result<DirFd, IntakeError> {
        let mut dir = self.base;
        for name in &self.components {
            dir = dir.open_subdir(name)?;
        }
        Ok(dir)
    }
}

fn canonical(path: &Path, what: &str) -> Result<PathBuf, IntakeError> {
    fs::canonicalize(path)
        .map_err(|err| IntakeError::Persistence(format!("{what} not resolvable: {err}")))
}

fn utf8_name(name: &OsStr) -> Result<String, IntakeError> {
    name.to_str().map(str::to_string).ok_or_else(|| {
        IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            format!("filename is not valid UTF-8: {}", name.to_string_lossy()),
        )
    })
}

fn not_a_file() -> IntakeError {
    IntakeError::Malformed("source is a directory; use the directory source_type".into())
}

fn symlink_rejected(name: &str) -> IntakeError {
    IntakeError::quarantine(
        QuarantineReason::UnsafeSymlink,
        format!("symlink rejected without following: {name}"),
    )
}

fn special_rejected(name: &str) -> IntakeError {
    IntakeError::quarantine(
        QuarantineReason::SpecialFile,
        format!("special or device file rejected: {name}"),
    )
}

fn type_changed(name: &str) -> IntakeError {
    IntakeError::quarantine(
        QuarantineReason::SuspiciousStructure,
        format!("filesystem object changed type during intake: {name}"),
    )
}

fn too_many_entries() -> IntakeError {
    IntakeError::quarantine_rule(
        QuarantineReason::EntryLimitExceeded,
        "directory entries exceed max_manifest_entry_count",
        "max_manifest_entry_count",
    )
}

#[cfg(unix)]
mod platform {
    use super::{
        not_a_file, special_rejected, symlink_rejected, too_many_entries, type_changed, utf8_name,
        validate_child_name, FsObjectKind, IntakeError, OpenedFile, OsStr, Path, QuarantineReason,
    };
    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::ffi::OsStrExt;

    /// Open directory descriptor; children are only reachable relative to it.
    #[derive(Debug)]
    pub struct DirFd {
        fd: OwnedFd,
    }

    const DIR_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    // O_NONBLOCK keeps an entry swapped for a FIFO from blocking the open.
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);

    impl DirFd {
        /// Open a directory by path; the final component must not be a symlink.
        ///
        /// # Errors
        /// Returns quarantine or persistence errors.
        pub fn open(path: &Path) -> Result<Self, IntakeError> {
            rustix::fs::open(path, DIR_FLAGS, Mode::empty())
                .map(|fd| Self { fd })
                .map_err(|err| match err {
                    Errno::LOOP | Errno::NOTDIR => type_changed(&path.to_string_lossy()),
                    _ => io_error(err, &path.to_string_lossy()),
                })
        }

        /// Read entry names in unspecified order, failing beyond `max_entries`.
        ///
        /// # Errors
        /// Returns permission, encoding, limit, or persistence errors.
        pub fn read_names(&self, max_entries: u32) -> Result<Vec<String>, IntakeError> {
            let mut names = Vec::new();
            for entry in Dir::read_from(&self.fd).map_err(|err| io_error(err, "directory"))? {
                let entry = entry.map_err(|err| io_error(err, "directory entry"))?;
                let raw = entry.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                if names.len() >= max_entries as usize {
                    return Err(too_many_entries());
                }
                names.push(utf8_name(OsStr::from_bytes(raw))?);
            }
            Ok(names)
        }

        /// Classify a child without following it.
        ///
        /// # Errors
        /// Returns path-safety or persistence errors.
        pub fn child_kind(&self, name: &str) -> Result<FsObjectKind, IntakeError> {
            validate_child_name(name)?;
            let stat = rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|err| io_error(err, name))?;
            Ok(match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => FsObjectKind::File,
                FileType::Directory => FsObjectKind::Dir,
                FileType::Symlink => FsObjectKind::Symlink,
                _ => FsObjectKind::Special,
            })
        }

        /// Open a child directory relative to this descriptor.
        ///
        /// # Errors
        /// Rejects symlinks and non-directories.
        pub fn open_subdir(&self, name: &str) -> Result<Self, IntakeError> {
            validate_child_name(name)?;
            match rustix::fs::openat(&self.fd, name, DIR_FLAGS, Mode::empty()) {
                Ok(fd) => Ok(Self { fd }),
                Err(Errno::LOOP | Errno::NOTDIR) => Err(match self.child_kind(name)? {
                    FsObjectKind::Symlink => symlink_rejected(name),
                    _ => type_changed(name),
                }),
                Err(err) => Err(io_error(err, name)),
            }
        }

        /// Open a child regular file relative to this descriptor.
        ///
        /// # Errors
        /// Rejects symlinks, directories, and special files.
        pub fn open_file(&self, name: &str) -> Result<OpenedFile, IntakeError> {
            // Classify first: opening a device node can have side effects.
            match self.child_kind(name)? {
                FsObjectKind::File => {}
                FsObjectKind::Symlink => return Err(symlink_rejected(name)),
                FsObjectKind::Special => return Err(special_rejected(name)),
                FsObjectKind::Dir => return Err(not_a_file()),
            }
            match rustix::fs::openat(&self.fd, name, FILE_FLAGS, Mode::empty()) {
                Ok(fd) => OpenedFile::new(std::fs::File::from(fd)),
                Err(Errno::LOOP) => Err(symlink_rejected(name)),
                Err(Errno::NXIO) => Err(special_rejected(name)),
                Err(err) => Err(io_error(err, name)),
            }
        }
    }

    fn io_error(err: Errno, name: &str) -> IntakeError {
        if err == Errno::ACCESS || err == Errno::PERM {
            IntakeError::quarantine(
                QuarantineReason::UnauthorizedSource,
                format!("permission denied: {name}"),
            )
        } else {
            IntakeError::Persistence(format!("{name}: {err}"))
        }
    }
}

#[cfg(not(unix))]
mod platform {
    use super::{
        not_a_file, special_rejected, symlink_rejected, too_many_entries, type_changed, utf8_name,
        validate_child_name, FsObjectKind, IntakeError, OpenedFile, Path, PathBuf,
        QuarantineReason,
    };
    use std::fs;

    /// Path-based directory handle (documented fallback, see the module docs).
    #[derive(Debug)]
    pub struct DirFd {
        path: PathBuf,
    }

    impl DirFd {
        /// Open a directory by path; it must not be a symlink.
        ///
        /// # Errors
        /// Returns quarantine or persistence errors.
        pub fn open(path: &Path) -> Result<Self, IntakeError> {
            match kind_of(path)? {
                FsObjectKind::Dir => Ok(Self {
                    path: path.to_path_buf(),
                }),
                _ => Err(type_changed(&path.to_string_lossy())),
            }
        }

        /// Read entry names in unspecified order, failing beyond `max_entries`.
        ///
        /// # Errors
        /// Returns permission, encoding, limit, or persistence errors.
        pub fn read_names(&self, max_entries: u32) -> Result<Vec<String>, IntakeError> {
            let mut names = Vec::new();
            for entry in fs::read_dir(&self.path).map_err(|err| io_error(&err, "directory"))? {
                let entry = entry.map_err(|err| io_error(&err, "directory entry"))?;
                if names.len() >= max_entries as usize {
                    return Err(too_many_entries());
                }
                names.push(utf8_name(&entry.file_name())?);
            }
            Ok(names)
        }

        /// Classify a child without following it.
        ///
        /// # Errors
        /// Returns path-safety or persistence errors.
        pub fn child_kind(&self, name: &str) -> Result<FsObjectKind, IntakeError> {
            validate_child_name(name)?;
            kind_of(&self.path.join(name))
        }

        /// Open a child directory.
        ///
        /// # Errors
        /// Rejects symlinks and non-directories.
        pub fn open_subdir(&self, name: &str) -> Result<Self, IntakeError> {
            match self.child_kind(name)? {
                FsObjectKind::Dir => Self::open(&self.path.join(name)),
                FsObjectKind::Symlink => Err(symlink_rejected(name)),
                _ => Err(type_changed(name)),
            }
        }

        /// Open a child regular file.
        ///
        /// # Errors
        /// Rejects symlinks, directories, and special files.
        pub fn open_file(&self, name: &str) -> Result<OpenedFile, IntakeError> {
            match self.child_kind(name)? {
                FsObjectKind::File => {}
                FsObjectKind::Symlink => return Err(symlink_rejected(name)),
                FsObjectKind::Special => return Err(special_rejected(name)),
                FsObjectKind::Dir => return Err(not_a_file()),
            }
            let file = fs::File::open(self.path.join(name)).map_err(|err| io_error(&err, name))?;
            if self.child_kind(name)? != FsObjectKind::File {
                return Err(type_changed(name));
            }
            OpenedFile::new(file)
        }
    }

    fn kind_of(path: &Path) -> Result<FsObjectKind, IntakeError> {
        let kind = fs::symlink_metadata(path)
            .map_err(|err| io_error(&err, &path.to_string_lossy()))?
            .file_type();
        Ok(if kind.is_symlink() {
            FsObjectKind::Symlink
        } else if kind.is_file() {
            FsObjectKind::File
        } else if kind.is_dir() {
            FsObjectKind::Dir
        } else {
            FsObjectKind::Special
        })
    }

    fn io_error(err: &std::io::Error, name: &str) -> IntakeError {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            IntakeError::quarantine(
                QuarantineReason::UnauthorizedSource,
                format!("permission denied: {name}"),
            )
        } else {
            IntakeError::Persistence(format!("{name}: {err}"))
        }
    }
}

pub use platform::DirFd;

fn validate_child_name(name: &str) -> Result<(), IntakeError> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(IntakeError::quarantine(
            QuarantineReason::PathTraversal,
            format!("illegal directory child name: {name:?}"),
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

/// Traversal mode recorded in directory manifests.
#[must_use]
pub const fn traversal_mode_label() -> &'static str {
    if cfg!(unix) {
        "openat_nofollow"
    } else {
        "path_revalidation_fallback"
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
