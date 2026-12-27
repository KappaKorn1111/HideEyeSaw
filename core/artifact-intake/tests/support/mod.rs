//! Shared harness: a workspace with a real vault, synthetic fixture builders, and one strict
//! check that every refused input must satisfy. All fixtures are generated; none are samples.

// Each test binary uses a different part of this module.
#![allow(dead_code, unreachable_pub)]

pub mod events;

use hideeyesaw_artifact_intake::custody::read_chain;
use hideeyesaw_artifact_intake::{
    intake, AuthorizationScope, IntakeBundle, IntakeConfig, IntakeRequest, IntakeState,
    QuarantineReason, QuarantineStatus, SourceType, ValidationStatus,
};
use hideeyesaw_domain::{AuditLog, AuditOutcome, EntityId};
use hideeyesaw_policy::{AuthError, AuthorizationServices, Caller, EnforcementPoint, SubjectType};
use hideeyesaw_vault::{ChainEventType, EncryptionConfig, UnavailableKeyProvider, Vault};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

/// Text planted in fixtures that must never reach the audit log or custody chain.
pub const MARKER: &str = "SENSITIVE-CONTENT-MARKER";

pub const AT: EnforcementPoint = EnforcementPoint::Intake;

/// Give a new subject one role in one case, through the real two-person approval.
pub fn enroll(auth: &AuthorizationServices, id: &str, kind: SubjectType, role: &str, case: &str) {
    let (roles, cases) = ([role.to_string()], [case.to_string()]);
    let admin = Caller::from("admin-a");
    auth.register_subject(&admin, id, kind, AT).unwrap();
    let Err(AuthError::ApprovalRequired(approval)) = auth.grant(&admin, id, &roles, &cases, AT)
    else {
        panic!("granting access must need approval");
    };
    auth.approve(&"admin-b".into(), &approval, "enrolment", AT)
        .unwrap();
    let caller = Caller::with_approval("admin-a", approval);
    auth.grant(&caller, id, &roles, &cases, AT).unwrap();
}

/// Bootstrap a database and enrol the actor every fixture request names.
pub fn staff(auth: &AuthorizationServices) {
    auth.bootstrap(&["admin-a".into(), "admin-b".into()])
        .unwrap();
    enroll(
        auth,
        "analyst-test",
        SubjectType::HumanUser,
        "analyst",
        "CASE-TEST",
    );
}

pub struct Lab {
    pub dir: TempDir,
    pub root: PathBuf,
    pub vault_root: PathBuf,
    pub cfg: IntakeConfig,
    pub audit: AuditLog,
}

impl Lab {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("authorized");
        fs::create_dir(&root).unwrap();
        let vault_root = dir.path().join("vault");
        let vault = Vault::initialize_vault(
            &vault_root,
            EncryptionConfig::synthetic_fixture_plaintext(),
            Arc::new(UnavailableKeyProvider::new("fixture-none")),
            AuditLog::new(),
            1 << 30,
        )
        .unwrap();
        staff(vault.authorization());
        let mut cfg = IntakeConfig::under_workspace(dir.path().join("workspace")).unwrap();
        staff(&cfg.authorization);
        cfg.vault_root = Some(vault_root.clone());
        Self {
            dir,
            root,
            vault_root,
            cfg,
            audit: AuditLog::new(),
        }
    }

    pub fn write(&self, relative: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    pub fn request(&self, source_type: SourceType, source: &Path) -> IntakeRequest {
        IntakeRequest {
            source_type,
            source_reference: source.display().to_string(),
            inline_utf8: None,
            declared_filename: source
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            declared_media_type: None,
            authorization: AuthorizationScope {
                case_id: "CASE-TEST".into(),
                actor_id: "analyst-test".into(),
                approval_id: None,
                authorized_root: Some(self.root.display().to_string()),
                allow_encrypted_archives: false,
            },
            acquired_at: None,
            collection_method: "synthetic-fixture".into(),
            notes: None,
        }
    }

    pub fn run(&self, request: &IntakeRequest) -> IntakeBundle {
        intake(request, &self.cfg, &self.audit).unwrap()
    }

    /// Write `bytes` under the authorized root and take the file in.
    pub fn file(&self, name: &str, bytes: impl AsRef<[u8]>) -> IntakeBundle {
        let path = self.write(name, bytes);
        self.run(&self.request(SourceType::File, &path))
    }

    pub fn tree(&self) -> IntakeBundle {
        self.run(&self.request(SourceType::Directory, &self.root))
    }

    pub fn vault(&self) -> Vault {
        let keys = Arc::new(UnavailableKeyProvider::new("fixture-none"));
        Vault::open(&self.vault_root, keys, AuditLog::new(), 1 << 30).unwrap()
    }

    pub fn stored_count(&self) -> usize {
        self.vault().list_artifacts("analyst-test").unwrap().len()
    }

    /// An accepted file must be readable from the vault, byte for byte.
    pub fn assert_accepted(&self, bundle: &IntakeBundle, original: &[u8]) {
        let result = &bundle.result;
        assert_eq!(
            result.lifecycle_state,
            IntakeState::Accepted,
            "{:?} {:?}",
            result.quarantine_reason,
            result.errors
        );
        assert_eq!(result.quarantine_status, QuarantineStatus::None);
        assert_eq!(result.quarantine_id, None);
        let id = EntityId::parse(result.artifact_id.as_deref().unwrap()).unwrap();
        let stored = self.vault().retrieve_artifact(id, "analyst-test").unwrap();
        assert!(stored == original, "stored bytes differ from the original");
        let events = self.assert_recorded(bundle);
        assert_eq!(*events.last().unwrap(), ChainEventType::Stored);
    }

    /// Checks every property required of a refused input.
    pub fn assert_refused(
        &self,
        bundle: &IntakeBundle,
        reason: QuarantineReason,
        limit: Option<&str>,
    ) {
        let result = &bundle.result;
        assert_eq!(
            result.quarantine_reason,
            Some(reason),
            "errors: {:?}, state: {}",
            result.errors,
            result.lifecycle_state
        );
        assert_eq!(result.triggered_limit.as_deref(), limit);
        assert_eq!(result.validation_status, ValidationStatus::Failed);
        assert_eq!(result.errors.len(), 1);

        // No trusted evidence.
        assert_eq!(result.artifact_id, None);
        assert_eq!(bundle.manifest.artifact_id, None);
        assert_eq!(self.stored_count(), 0);
        assert!(bundle.records.is_empty());

        // Content is quarantined exactly as read, or was never read and is rejected.
        let expected_event = if let Some(id) = &result.quarantine_id {
            assert_eq!(result.lifecycle_state, IntakeState::Quarantined);
            assert_eq!(result.quarantine_status, QuarantineStatus::Pending);
            let pending = self.cfg.quarantine_root.join(format!("pending/{id}.bin"));
            let held = fs::read(pending).unwrap();
            assert_eq!(
                Some(hideeyesaw_artifact_intake::sha256_hex(&held)),
                result.sha256
            );
            ChainEventType::Quarantined
        } else {
            assert_eq!(result.lifecycle_state, IntakeState::Rejected);
            assert_eq!(result.quarantine_status, QuarantineStatus::Rejected);
            assert_eq!(result.sha256, None);
            if reason == QuarantineReason::IntegrityFailure {
                ChainEventType::IntegrityCheckFailed
            } else {
                ChainEventType::Annotated
            }
        };
        let events = self.assert_recorded(bundle);
        assert_eq!(*events.last().unwrap(), expected_event);

        let denied = self.audit.events().into_iter().any(|event| {
            event.outcome == AuditOutcome::Denied
                && event.correlation_id.as_ref() == Some(&result.intake_request_id)
                && event
                    .reason
                    .is_some_and(|text| text.starts_with(reason.as_str()))
        });
        assert!(denied, "no denied audit event");
    }

    /// Manifest saved, custody chain intact and complete, no content in logs, no temp files.
    pub fn assert_recorded(&self, bundle: &IntakeBundle) -> Vec<ChainEventType> {
        let result = &bundle.result;
        let manifest_id = result.manifest_reference.as_deref().unwrap();
        assert!(self.cfg.manifest_path(manifest_id).is_file());

        let path = self.cfg.chain_path(&result.intake_request_id);
        let chain = read_chain(&path).unwrap();
        for (_, to) in &bundle.lifecycle.history {
            let action = format!("intake.transition.{to}");
            assert!(
                chain.iter().any(|event| event.reason == action),
                "custody chain has no {action}"
            );
        }
        let custody = fs::read_to_string(path).unwrap();
        let audit = serde_json::to_string(&self.audit.events()).unwrap();
        assert!(!custody.contains(MARKER), "content leaked to custody");
        assert!(!audit.contains(MARKER), "content leaked to the audit log");

        for entry in fs::read_dir(&self.cfg.temp_root).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(name.contains(".lock"), "temporary file left behind: {name}");
        }
        chain.into_iter().map(|event| event.event_type).collect()
    }
}

/// A ZIP member with every header field under the test's control.
pub struct Member {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub size: u64,
    pub method: u16,
    pub flags: u16,
    pub mode: u32,
}

impl Member {
    pub fn stored(name: impl AsRef<[u8]>, data: impl AsRef<[u8]>) -> Self {
        Self {
            name: name.as_ref().to_vec(),
            size: data.as_ref().len() as u64,
            data: data.as_ref().to_vec(),
            method: 0,
            flags: 0,
            mode: 0o100_644,
        }
    }
}

/// Build a ZIP archive byte by byte. Sizes above 32 bits use a ZIP64 extra field.
pub fn zip_of(members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for member in members {
        let offset = u32::try_from(out.len()).unwrap();
        let crc = crc32fast::hash(&member.data);
        let zip64 = u32::try_from(member.size).is_err();
        let size = u32::try_from(member.size).unwrap_or(u32::MAX);
        let mut extra = Vec::new();
        if zip64 {
            extra.extend(1_u16.to_le_bytes());
            extra.extend(8_u16.to_le_bytes());
            extra.extend(member.size.to_le_bytes());
        }
        let mut common = Vec::new();
        common.extend(45_u16.to_le_bytes());
        common.extend(member.flags.to_le_bytes());
        common.extend(member.method.to_le_bytes());
        common.extend([0, 0, 0x21, 0]);
        common.extend(crc.to_le_bytes());
        common.extend(len32(&member.data).to_le_bytes());
        common.extend(size.to_le_bytes());
        common.extend(len16(&member.name).to_le_bytes());
        common.extend(len16(&extra).to_le_bytes());

        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(&member.name);
        out.extend(&extra);
        out.extend(&member.data);

        central.extend(b"PK\x01\x02");
        central.extend(0x032d_u16.to_le_bytes());
        central.extend(&common);
        central.extend([0; 6]);
        central.extend((member.mode << 16).to_le_bytes());
        central.extend(offset.to_le_bytes());
        central.extend(&member.name);
        central.extend(&extra);
    }
    let count = len16(members).to_le_bytes();
    let start = len32(&out);
    out.extend(&central);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(count);
    out.extend(count);
    out.extend(len32(&central).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0, 0]);
    out
}

/// Add ZIP64 end records, which take precedence over the classic one, to an archive.
pub fn with_zip64_end(archive: &[u8], count: u64) -> Vec<u8> {
    let (body, classic) = archive.split_at(archive.len() - 22);
    let field = |at: usize| u32::from_le_bytes(classic[at..at + 4].try_into().unwrap());
    let mut out = body.to_vec();
    out.extend(b"PK\x06\x06");
    out.extend(44_u64.to_le_bytes());
    out.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend(u64::from(field(12)).to_le_bytes());
    out.extend(u64::from(field(16)).to_le_bytes());
    out.extend(b"PK\x06\x07\0\0\0\0");
    out.extend((body.len() as u64).to_le_bytes());
    out.extend(1_u32.to_le_bytes());
    out.extend(classic);
    out
}

/// A deflated archive holding one run of zeros.
pub fn deflated_zeros(size: usize) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options =
        zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    zip.start_file("zeros.bin", options).unwrap();
    zip.write_all(&vec![0; size]).unwrap();
    zip.finish().unwrap().into_inner()
}

/// 2020-01-01T00:00:00Z as a FILETIME.
pub const EVENT_TIME: u64 = 132_223_104_000_000_000;

pub struct Event {
    pub id: u64,
    pub time: u64,
    pub channel: &'static str,
}

impl Event {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            time: EVENT_TIME,
            channel: "Security",
        }
    }
}

const CHUNK: usize = 4_096;

/// Build a one-chunk EVTX file with valid checksums.
pub fn evtx_of(events: &[Event]) -> Vec<u8> {
    let bodies: Vec<_> = events
        .iter()
        .map(|event| {
            (event.id, event.time, |out: &mut Vec<u8>| {
                binary_xml(out, event);
            })
        })
        .collect();
    evtx_with(&bodies)
}

/// One record with arbitrary binary XML and valid checksums.
pub fn raw_evtx(xml: &[u8]) -> Vec<u8> {
    evtx_with(&[(1, EVENT_TIME, |out: &mut Vec<u8>| out.extend(xml))])
}

/// Records given as header id, header time, and a writer of their binary XML into the chunk.
pub fn evtx_with(records: &[(u64, u64, impl Fn(&mut Vec<u8>))]) -> Vec<u8> {
    let mut chunk = vec![0_u8; 512];
    for (id, time, write_xml) in records {
        let start = chunk.len();
        chunk.extend([0x2a, 0x2a, 0, 0, 0, 0, 0, 0]);
        chunk.extend(id.to_le_bytes());
        chunk.extend(time.to_le_bytes());
        write_xml(&mut chunk);
        let size = len32(&chunk[start..]) + 4;
        chunk.extend(size.to_le_bytes());
        chunk[start + 4..start + 8].copy_from_slice(&size.to_le_bytes());
    }
    let free = len32(&chunk);
    assert!(free <= 65_536);
    chunk.resize(65_536, 0);
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    chunk[40..44].copy_from_slice(&128_u32.to_le_bytes());
    chunk[48..52].copy_from_slice(&free.to_le_bytes());

    let mut file = vec![0_u8; CHUNK];
    file[..8].copy_from_slice(b"ElfFile\0");
    file[24..32].copy_from_slice(&(records.len() as u64 + 1).to_le_bytes());
    file[32..36].copy_from_slice(&128_u32.to_le_bytes());
    file[36..38].copy_from_slice(&1_u16.to_le_bytes());
    file[38..40].copy_from_slice(&3_u16.to_le_bytes());
    file[40..42].copy_from_slice(&4_096_u16.to_le_bytes());
    file[42..44].copy_from_slice(&1_u16.to_le_bytes());
    file.extend(chunk);
    seal_evtx(&mut file);
    file
}

/// Recalculate every checksum, so that a test's damage is not caught by the checksum first.
pub fn seal_evtx(file: &mut [u8]) {
    let (header, chunk) = file.split_at_mut(CHUNK);
    let crc = crc32fast::hash(&header[..120]);
    header[124..128].copy_from_slice(&crc.to_le_bytes());
    let free = u32::from_le_bytes(chunk[48..52].try_into().unwrap()) as usize;
    let data = crc32fast::hash(&chunk[512..free.clamp(512, 65_536)]);
    chunk[52..56].copy_from_slice(&data.to_le_bytes());
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&chunk[..120]);
    hasher.update(&chunk[128..512]);
    chunk[124..128].copy_from_slice(&hasher.finalize().to_le_bytes());
}

/// Offset of the first record in a file from [`evtx_of`].
pub const FIRST_RECORD: usize = CHUNK + 512;

fn binary_xml(out: &mut Vec<u8>, event: &Event) {
    out.extend([0x0f, 1, 1, 0]);
    open(out, "Event", &[]);
    open(out, "System", &[]);
    open(out, "Provider", &[("Name", "HideEyeSaw-Synthetic")]);
    out.push(0x03);
    for (name, value) in [
        ("EventID", "4624"),
        ("Level", "4"),
        ("EventRecordID", &event.id.to_string()),
        ("Channel", event.channel),
    ] {
        open(out, name, &[]);
        out.push(0x02);
        text(out, value);
        out.push(0x04);
    }
    open(
        out,
        "Execution",
        &[("ProcessID", "4242"), ("ThreadID", "7")],
    );
    out.push(0x03);
    out.push(0x04);
    open(out, "EventData", &[]);
    out.push(0x02);
    text(out, &format!("{MARKER} cmd.exe /c calc.exe"));
    out.extend([0x04, 0x04, 0x00]);
}

fn open(out: &mut Vec<u8>, name: &str, attributes: &[(&str, &str)]) {
    out.push(if attributes.is_empty() { 0x01 } else { 0x41 });
    out.extend([0xff, 0xff]);
    // Element sizes are advisory for a reader that walks tokens.
    out.extend(0_u32.to_le_bytes());
    inline_name(out, name);
    if !attributes.is_empty() {
        out.extend(0_u32.to_le_bytes());
        for &(key, value) in attributes {
            out.push(0x06);
            inline_name(out, key);
            text(out, value);
        }
    } else if name == "Event" || name == "System" {
        out.push(0x02);
    }
}

pub fn inline_name(out: &mut Vec<u8>, name: &str) {
    let offset = len32(out) + 4;
    out.extend(offset.to_le_bytes());
    out.extend([0; 6]);
    out.extend(len16(name.as_bytes()).to_le_bytes());
    out.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    out.extend([0, 0]);
}

fn text(out: &mut Vec<u8>, value: &str) {
    out.extend([0x05, 0x01]);
    out.extend(len16(value.as_bytes()).to_le_bytes());
    out.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
}

fn len16<T>(items: &[T]) -> u16 {
    u16::try_from(items.len()).unwrap()
}

fn len32<T>(items: &[T]) -> u32 {
    u32::try_from(items.len()).unwrap()
}
