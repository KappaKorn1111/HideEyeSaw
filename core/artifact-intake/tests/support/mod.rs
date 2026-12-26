//! Shared builders for intake integration tests. All content is synthetic.
#![allow(dead_code, unreachable_pub)]

pub mod evtx;

use hideeyesaw_artifact_intake::{
    intake_with_recovery, AuthorizationScope, IntakeBundle, IntakeConfig, IntakeLimits,
    IntakeRequest, IntakeState, QuarantineReason, SourceType,
};
use hideeyesaw_domain::AuditLog;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Workspace plus an authorized evidence root.
pub struct Lab {
    pub dir: TempDir,
    pub config: IntakeConfig,
}

impl Lab {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("evidence")).unwrap();
        let config = IntakeConfig::under_workspace(dir.path().join("workspace")).unwrap();
        Self { dir, config }
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().join("evidence")
    }

    pub fn write(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.root().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    pub fn request(&self, source_type: SourceType, path: &Path) -> IntakeRequest {
        IntakeRequest {
            source_type,
            source_reference: path.to_string_lossy().into(),
            inline_utf8: None,
            declared_filename: path.file_name().unwrap().to_string_lossy().into(),
            declared_media_type: None,
            authorization: AuthorizationScope {
                case_id: "CASE-HARDENING".into(),
                actor_id: "analyst".into(),
                authorized_root: Some(self.root().to_string_lossy().into()),
                allow_encrypted_archives: false,
            },
            acquired_at: None,
            collection_method: "synthetic-fixture".into(),
            notes: None,
        }
    }

    pub fn run(&self, request: &IntakeRequest) -> IntakeBundle {
        intake_with_recovery(request, &self.config, &AuditLog::new()).unwrap()
    }

    /// Write `content` under the root and run a file intake on it.
    pub fn file(&self, name: &str, content: &[u8]) -> IntakeBundle {
        let path = self.write(name, content);
        self.run(&self.request(SourceType::File, &path))
    }

    pub fn directory(&self, path: &Path) -> IntakeBundle {
        self.run(&self.request(SourceType::Directory, path))
    }

    /// Number of content objects copied into `quarantine/pending`.
    pub fn pending(&self) -> usize {
        fs::read_dir(self.config.quarantine_root.join("pending"))
            .unwrap()
            .count()
    }
}

/// Production limits with one field replaced by name.
pub fn limits_with(name: &str, value: u64) -> IntakeLimits {
    let mut limits = serde_json::to_value(IntakeLimits::production()).unwrap();
    assert!(limits.get(name).is_some(), "unknown limit {name}");
    limits[name] = value.into();
    serde_json::from_value(limits).unwrap()
}

#[track_caller]
pub fn assert_accepted(bundle: &IntakeBundle) {
    assert_eq!(
        bundle.result.lifecycle_state,
        IntakeState::Accepted,
        "{:?}",
        bundle.result.errors
    );
    assert!(bundle.result.errors.is_empty());
}

#[track_caller]
pub fn assert_quarantined(bundle: &IntakeBundle, reason: QuarantineReason) {
    assert_eq!(
        (
            bundle.result.lifecycle_state,
            bundle.result.quarantine_reason
        ),
        (IntakeState::Quarantined, Some(reason)),
        "{:?}",
        bundle.result.errors
    );
    assert!(bundle.result.quarantine_id.is_some());
    assert!(bundle.records.is_empty());
}

#[track_caller]
pub fn assert_rejected(bundle: &IntakeBundle, reason: QuarantineReason) {
    assert_eq!(
        (
            bundle.result.lifecycle_state,
            bundle.result.quarantine_reason
        ),
        (IntakeState::Rejected, Some(reason)),
        "{:?}",
        bundle.result.errors
    );
    assert!(bundle.result.quarantine_id.is_none());
    assert!(bundle.result.sha256.is_none());
}

pub fn has_warning(bundle: &IntakeBundle, text: &str) -> bool {
    bundle.result.warnings.iter().any(|w| w.contains(text))
}

pub fn zip_bytes(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    zip_with(entries, FileOptions::default().compression_method(method))
}

pub fn zip_with(entries: &[(&str, &[u8])], options: FileOptions) -> Vec<u8> {
    let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// Offset of the only occurrence of a ZIP structure signature.
pub fn find_signature(bytes: &[u8], signature: &[u8; 4]) -> usize {
    let mut found = bytes
        .windows(4)
        .enumerate()
        .filter(|(_, window)| window == signature);
    let at = found.next().expect("signature").0;
    assert!(found.next().is_none(), "signature is ambiguous");
    at
}

/// Set the Unix mode of a single-entry archive in its central directory.
pub fn set_unix_mode(bytes: &mut [u8], mode: u32) {
    let central = find_signature(bytes, b"PK\x01\x02");
    bytes[central + 5] = 3;
    bytes[central + 38..central + 42].copy_from_slice(&(mode << 16).to_le_bytes());
}
