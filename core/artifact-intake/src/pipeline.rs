//! Unified secure artifact-intake pipeline.
//!
//! A source is opened once, through descriptors, and read once. Every later step,
//! including quarantine after a failure, uses those captured bytes; the source path
//! is never looked up again.

use crate::concurrency::IntakeJobPermit;
use crate::custody::{clamp_text, IntakeCustodyLog};
use crate::detect::{detect_format, extension_of};
use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{
    csv::parse_csv, directory::parse_directory, evtx::parse_evtx, json::parse_json, xml::parse_xml,
    zip::parse_zip, ParseContext, ParseOutcome,
};
use crate::lifecycle::{assert_intake_transition, IntakeLifecycle, IntakeState};
use crate::limits::IntakeLimits;
use crate::manifest::{base_manifest, IntakeManifest, ManifestKind};
use crate::path_safety::{file_too_large, normalize_relative, DirFd, OpenedFile, ScopedSource};
use crate::quarantine::QuarantineStore;
use crate::types::{
    DetectedFormat, IntakeRequest, IntakeResult, IntegrityStatus, QuarantineStatus, SourceType,
    ValidationStatus,
};
use crate::vault_bridge::{store_accepted_in_vault, VaultHandOff};
use chrono::Utc;
use hideeyesaw_domain::{AuditEvent, AuditLog, AuditOutcome, SCHEMA_VERSION};
use hideeyesaw_vault::{ActorType, ChainEventType};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Chunk size for inline content, matching file reads.
const INLINE_CHUNK: usize = 64 * 1024;
/// Largest number of warnings the result and manifest schemas accept.
const MAX_WARNINGS: usize = 10_000;

/// Runtime configuration for an intake session.
pub struct IntakeConfig {
    /// Resource limits.
    pub limits: IntakeLimits,
    /// Quarantine root (separate from trusted vault).
    pub quarantine_root: PathBuf,
    /// Temporary working root.
    pub temp_root: PathBuf,
    /// Optional vault hand-off (requires key provider; never auto-creates plaintext in production).
    pub vault: Option<VaultHandOff>,
    /// Optional CSV delimiter override.
    pub csv_delimiter: Option<u8>,
}

impl IntakeConfig {
    /// Build config with production limits under a workspace root.
    ///
    /// # Errors
    /// Returns persistence errors when directories cannot be created.
    pub fn under_workspace(workspace: impl Into<PathBuf>) -> Result<Self, IntakeError> {
        let workspace = workspace.into();
        let quarantine_root = workspace.join("quarantine");
        let temp_root = workspace.join("temporary");
        fs::create_dir_all(&quarantine_root)
            .map_err(|err| IntakeError::Persistence(err.to_string()))?;
        fs::create_dir_all(&temp_root).map_err(|err| IntakeError::Persistence(err.to_string()))?;
        QuarantineStore::open(&quarantine_root)?;
        Ok(Self {
            limits: IntakeLimits::production(),
            quarantine_root,
            temp_root,
            vault: None,
            csv_delimiter: None,
        })
    }

    /// Convenience: set vault root only when a key provider is also supplied.
    pub fn with_vault_handoff(
        mut self,
        vault_root: PathBuf,
        key_provider: Arc<dyn hideeyesaw_vault::KeyProvider>,
        allow_plaintext_synthetic_fixtures: bool,
    ) -> Self {
        self.vault = Some(VaultHandOff {
            vault_root,
            key_provider,
            allow_plaintext_synthetic_fixtures,
        });
        self
    }
}

/// Outcome bundle from a full intake run.
#[derive(Debug)]
pub struct IntakeBundle {
    /// Structured result.
    pub result: IntakeResult,
    /// Normalized manifest.
    pub manifest: IntakeManifest,
    /// Lifecycle transitions recorded.
    pub lifecycle: IntakeLifecycle,
    /// Normalized records (bounded).
    pub records: Vec<Map<String, Value>>,
}

/// Run intake and record its outcome, whether accepted, quarantined, or rejected.
///
/// Every outcome carries the same `intake_request_id` in its result, manifest,
/// custody chain, and quarantine record.
///
/// # Errors
/// Returns an error only when no valid record of the attempt can be written: the
/// request itself is incomplete, or the quarantine workspace cannot be written.
pub fn intake_with_recovery(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    validate_request(request)?;
    let started = Instant::now();
    let id = uuid::Uuid::now_v7().to_string();
    let job_temp = config.temp_root.join(&id);
    let ctx = ParseContext::new(&config.limits, &job_temp, started);
    QuarantineStore::open(&config.quarantine_root)?;
    let mut job = IntakeJob {
        request,
        config,
        audit,
        ctx: &ctx,
        custody: IntakeCustodyLog::open(&config.quarantine_root, &id)?,
        id,
        lifecycle: IntakeLifecycle::new(),
        captured: None,
        detected: DetectedFormat::Unknown,
        warnings: Vec::new(),
    };
    job.transition(
        IntakeState::Preflight,
        "authorization fields validated",
        None,
        Map::new(),
    )?;
    match job.run() {
        Ok(bundle) => Ok(bundle),
        Err(failure) => job.record_failure(&failure),
    }
}

/// Source content read exactly once.
struct Captured {
    bytes: Vec<u8>,
    sha256: String,
}

/// An opened source, before its content is read.
enum Source {
    File(OpenedFile),
    Inline,
    Directory(DirFd),
}

/// A failure, naming the directory child that caused it when there is one.
struct Failure {
    error: IntakeError,
    child: Option<String>,
}

impl From<IntakeError> for Failure {
    fn from(error: IntakeError) -> Self {
        Self { error, child: None }
    }
}

struct IntakeJob<'a> {
    request: &'a IntakeRequest,
    config: &'a IntakeConfig,
    audit: &'a AuditLog,
    ctx: &'a ParseContext<'a>,
    id: String,
    lifecycle: IntakeLifecycle,
    custody: IntakeCustodyLog,
    captured: Option<Captured>,
    detected: DetectedFormat,
    warnings: Vec<String>,
}

impl IntakeJob<'_> {
    fn run(&mut self) -> Result<IntakeBundle, Failure> {
        let _permit = IntakeJobPermit::acquire(
            &self.config.temp_root.join(".intake-slots"),
            self.ctx.limits,
        )?;
        normalize_relative(&self.request.declared_filename)?;
        let source = self.open_source()?;
        self.ctx.check_timeout()?;

        self.step(IntakeState::Hashing, "source opened within scope")?;
        let directory = self.capture(source)?;

        self.detected = match &self.captured {
            Some(captured) => detect_format(
                &captured.bytes,
                extension_of(&self.request.declared_filename),
            ),
            None => DetectedFormat::Directory,
        };
        self.step(IntakeState::TypeDetected, self.detected.media_type())?;
        self.step(IntakeState::Validating, "checking type policy")?;
        self.check_type()?;

        self.step(IntakeState::Parsing, self.detected.parser_name())?;
        self.ctx.check_timeout()?;
        let outcome = self.parse(directory.as_ref())?;
        self.step(IntakeState::ManifestGenerated, "content validated")?;
        self.accept(outcome).map_err(Failure::from)
    }

    /// Open the source without following symlinks or leaving its authorized root.
    fn open_source(&self) -> Result<Source, IntakeError> {
        let root = self
            .request
            .authorization
            .authorized_root
            .as_deref()
            .map(Path::new);
        let path = Path::new(&self.request.source_reference);
        match self.request.source_type {
            SourceType::Bytes => Ok(Source::Inline),
            SourceType::File | SourceType::Archive => ScopedSource::resolve(root, path)?
                .open_file()
                .map(Source::File),
            SourceType::Directory => {
                if root.is_none() {
                    return Err(IntakeError::Unauthorized(
                        "directory intake requires authorization.authorized_root".into(),
                    ));
                }
                ScopedSource::resolve(root, path)?
                    .open_dir()
                    .map(Source::Directory)
            }
        }
    }

    /// Read and hash the content once, enforcing limits on every chunk.
    fn capture(&mut self, source: Source) -> Result<Option<DirFd>, IntakeError> {
        let max = self.ctx.limits.max_file_size_bytes;
        let mut bytes = Vec::new();
        let mut hasher = Sha256::new();
        let mut on_chunk = |chunk: &[u8]| {
            self.ctx.check_timeout()?;
            self.ctx
                .account_memory(chunk.len() as u64, "source_content")?;
            hasher.update(chunk);
            bytes.extend_from_slice(chunk);
            Ok(())
        };
        match source {
            Source::Directory(dir) => return Ok(Some(dir)),
            Source::File(file) => {
                if file.size() > max {
                    return Err(file_too_large());
                }
                file.read_stable(max, on_chunk)?;
            }
            Source::Inline => {
                let text = self
                    .request
                    .inline_utf8
                    .as_deref()
                    .ok_or(IntakeError::MissingField("inline_utf8"))?;
                if text.len() as u64 > max {
                    return Err(file_too_large());
                }
                for chunk in text.as_bytes().chunks(INLINE_CHUNK) {
                    on_chunk(chunk)?;
                }
            }
        }
        self.captured = Some(Captured {
            sha256: hex::encode(hasher.finalize()),
            bytes,
        });
        Ok(None)
    }

    fn check_type(&self) -> Result<(), IntakeError> {
        if self.detected == DetectedFormat::Unknown {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsupportedType,
                "unsupported or undetectable media type",
            ));
        }
        if let Some(declared) = declared_media_type(self.request) {
            if self.detected != DetectedFormat::Directory
                && !declared_matches(&declared, self.detected)
            {
                return Err(IntakeError::quarantine(
                    QuarantineReason::TypeMismatch,
                    format!(
                        "declared media type {declared} does not match detected {}",
                        self.detected.media_type()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Parse inside a private temporary directory that is always removed.
    fn parse(&mut self, directory: Option<&DirFd>) -> Result<ParseOutcome, Failure> {
        let temp = self.ctx.temp_root;
        fs::create_dir_all(temp)
            .map_err(|err| IntakeError::Persistence(format!("temp mkdir: {err}")))?;
        let outcome = self.parse_content(directory);
        if let Err(err) = fs::remove_dir_all(temp) {
            self.warnings
                .push(format!("temporary files could not be removed: {err}"));
        }
        outcome
    }

    fn parse_content(&self, directory: Option<&DirFd>) -> Result<ParseOutcome, Failure> {
        let manifest = self.base_manifest(ManifestKind::from_format(self.detected));
        if let Some(dir) = directory {
            return parse_directory(dir, manifest, self.ctx).map_err(|err| Failure {
                error: err.error,
                child: err.child,
            });
        }
        let bytes = self
            .captured
            .as_ref()
            .map_or(&[][..], |captured| captured.bytes.as_slice());
        let outcome = match self.detected {
            DetectedFormat::Json => parse_json(bytes, manifest, self.ctx),
            DetectedFormat::Xml => parse_xml(bytes, manifest, self.ctx),
            DetectedFormat::Csv => parse_csv(bytes, manifest, self.ctx, self.config.csv_delimiter),
            DetectedFormat::Zip => parse_zip(
                bytes,
                manifest,
                self.ctx,
                self.request.authorization.allow_encrypted_archives,
            ),
            DetectedFormat::Evtx => parse_evtx(bytes, manifest, self.ctx),
            DetectedFormat::Directory | DetectedFormat::Unknown => Err(IntakeError::quarantine(
                QuarantineReason::UnsupportedType,
                "no parser for detected type",
            )),
        };
        outcome.map_err(Failure::from)
    }

    fn accept(&mut self, outcome: ParseOutcome) -> Result<IntakeBundle, IntakeError> {
        let mut manifest = outcome.manifest;
        self.warnings.extend(outcome.warnings);

        let handoff = match (&self.config.vault, &self.captured) {
            (Some(vault), Some(captured)) => {
                let artifact_id = store_accepted_in_vault(
                    vault,
                    self.request,
                    &captured.bytes,
                    &captured.sha256,
                    self.detected.media_type(),
                    self.ctx.limits.max_file_size_bytes,
                )?;
                // Recorded at once so a later failure still shows what the vault holds.
                self.custody.record(
                    ChainEventType::Stored,
                    (ActorType::Service, &self.request.authorization.actor_id),
                    "content stored in evidence vault",
                    Some(&self.request.source_reference),
                    Some(&format!("vault://artifact/{artifact_id}")),
                    Map::new(),
                )?;
                manifest.artifact_id = Some(artifact_id);
                manifest.integrity_status = IntegrityStatus::Verified;
                "stored"
            }
            (Some(_), None) => {
                self.warnings.push(
                    "directory inventory only: file contents were not stored in the vault".into(),
                );
                "not_stored_directory_inventory_only"
            }
            (None, _) => "not_configured",
        };
        if manifest.artifact_id.is_none() {
            manifest.artifact_id = Some(uuid::Uuid::now_v7().to_string());
        }
        if self.detected == DetectedFormat::Directory {
            manifest.integrity_status = IntegrityStatus::Calculated;
            for child in &manifest.child_entries {
                self.custody.record(
                    ChainEventType::Imported,
                    (ActorType::Service, &self.request.authorization.actor_id),
                    "directory child accepted",
                    Some(&self.request.source_reference),
                    Some(&child.normalized_member_path),
                    Map::from_iter([
                        ("entry_type".to_string(), json!(child.entry_type)),
                        ("sha256".to_string(), json!(child.member_sha256)),
                    ]),
                )?;
            }
        }
        manifest
            .format_metadata
            .insert("vault_handoff".into(), json!(handoff));
        manifest.warnings = bounded(std::mem::take(&mut self.warnings));
        manifest.validation_status = if manifest.warnings.is_empty() {
            ValidationStatus::Passed
        } else {
            ValidationStatus::PassedWithWarnings
        };
        self.persist(&manifest)?;
        self.step(IntakeState::Accepted, "intake accepted")?;
        Ok(self.bundle(manifest, outcome.records, None, None))
    }

    /// Quarantine or reject using only what was already captured.
    fn record_failure(&mut self, failure: &Failure) -> Result<IntakeBundle, IntakeError> {
        let error = &failure.error;
        let reason = error
            .quarantine_reason()
            .unwrap_or(QuarantineReason::ParserFailure);
        let detail = clamp_text(&error.to_string());
        let limit = match error {
            IntakeError::Quarantined { rule, .. } => rule.clone(),
            IntakeError::Timeout { .. } => Some("max_processing_time_seconds".into()),
            _ => None,
        };
        let mut target = match error {
            IntakeError::Persistence(_) | IntakeError::InvalidTransition { .. } => {
                IntakeState::Failed
            }
            IntakeError::Rejected { .. } | IntakeError::Unauthorized(_) => IntakeState::Rejected,
            _ if self.captured.is_some() => IntakeState::Quarantined,
            IntakeError::Vault(_) => IntakeState::Failed,
            _ => IntakeState::Rejected,
        };
        if assert_intake_transition(self.lifecycle.state, target).is_err() {
            target = IntakeState::Failed;
        }

        let actor = &self.request.authorization.actor_id;
        let mut quarantine_id = None;
        if let (IntakeState::Quarantined, Some(captured)) = (target, &self.captured) {
            let record = QuarantineStore::open(&self.config.quarantine_root)?.store_pending(
                &self.id,
                &self.request.source_reference,
                Some(&captured.sha256),
                Some(captured.bytes.len() as u64),
                self.detected.media_type(),
                reason,
                limit.as_deref(),
                actor,
                None,
                Some(&captured.bytes),
            )?;
            quarantine_id = Some(record.quarantine_id);
        }
        if let Some(child) = &failure.child {
            self.custody.record(
                ChainEventType::Rejected,
                (ActorType::Service, actor),
                &detail,
                Some(&self.request.source_reference),
                Some(child),
                Map::from_iter([("reason".to_string(), json!(reason.as_str()))]),
            )?;
        }

        let (kind, quarantine_status) = match target {
            IntakeState::Quarantined => (ManifestKind::QuarantinedInput, QuarantineStatus::Pending),
            IntakeState::Rejected => (ManifestKind::RejectedInput, QuarantineStatus::Rejected),
            _ => (ManifestKind::RejectedInput, QuarantineStatus::None),
        };
        let mut manifest = self.base_manifest(kind);
        if !self
            .lifecycle
            .history
            .iter()
            .any(|(_, to)| *to == IntakeState::Parsing)
        {
            manifest.parser_name = DetectedFormat::Unknown.parser_name().into();
        }
        manifest.validation_status = ValidationStatus::Failed;
        manifest.quarantine_status = quarantine_status;
        manifest.quarantine_reason = Some(reason);
        manifest.errors.push(detail.clone());
        manifest.warnings = bounded(std::mem::take(&mut self.warnings));
        let mut metadata = Map::from_iter([("reason".to_string(), json!(reason.as_str()))]);
        if let Some(limit) = &limit {
            metadata.insert("triggered_limit".into(), json!(limit));
            manifest
                .format_metadata
                .insert("triggered_limit".into(), json!(limit));
        }
        self.persist(&manifest)?;
        let destination = quarantine_id
            .as_ref()
            .map(|id| format!("quarantine://{id}"));
        self.transition(target, &detail, destination.as_deref(), metadata)?;
        Ok(self.bundle(manifest, Vec::new(), limit, quarantine_id))
    }

    fn step(&mut self, to: IntakeState, reason: &str) -> Result<(), IntakeError> {
        self.transition(to, reason, None, Map::new())
    }

    /// Change state only once the transition is valid and in the custody chain.
    fn transition(
        &mut self,
        to: IntakeState,
        reason: &str,
        destination: Option<&str>,
        mut metadata: Map<String, Value>,
    ) -> Result<(), IntakeError> {
        let from = self.lifecycle.state;
        assert_intake_transition(from, to)?;
        metadata.insert("from_state".into(), json!(from));
        metadata.insert("to_state".into(), json!(to));
        if let (IntakeState::TypeDetected, Some(captured)) = (to, &self.captured) {
            metadata.insert("sha256".into(), json!(captured.sha256));
        }
        let actor = &self.request.authorization.actor_id;
        self.custody.record(
            custody_event(to),
            (ActorType::Service, actor),
            reason,
            Some(&self.request.source_reference),
            destination,
            metadata,
        )?;
        self.lifecycle.transition(to)?;
        let denied = matches!(
            to,
            IntakeState::Quarantined | IntakeState::Rejected | IntakeState::Failed
        );
        self.audit.record(AuditEvent {
            actor_id: actor.clone(),
            action: format!("intake.transition.{}", to.as_str()),
            occurred_at: Utc::now(),
            outcome: if denied {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Allowed
            },
            reason: denied.then(|| reason.to_string()),
            job_id: None,
            correlation_id: Some(self.id.clone()),
        });
        Ok(())
    }

    fn base_manifest(&self, kind: ManifestKind) -> IntakeManifest {
        let request = self.request;
        let mut manifest = base_manifest(
            &self.id,
            &request.source_reference,
            request.source_type_str(),
            &request.authorization.case_id,
            &request.declared_filename,
            &normalize_relative(&request.declared_filename)
                .unwrap_or_else(|_| "unavailable".into()),
            self.detected,
            declared_media_type(request),
            self.captured
                .as_ref()
                .map_or(0, |captured| captured.bytes.len() as u64),
            self.captured
                .as_ref()
                .map(|captured| captured.sha256.clone()),
            request.acquired_at,
            provenance_map(request),
            kind,
        );
        manifest.chain_of_custody_reference = Some(self.custody.reference());
        manifest
    }

    fn persist(&self, manifest: &IntakeManifest) -> Result<(), IntakeError> {
        let path = self
            .config
            .quarantine_root
            .join("manifests")
            .join(format!("{}.intake.json", self.id));
        let canonical = manifest
            .to_canonical_json()
            .map_err(IntakeError::Persistence)?;
        fs::write(&path, canonical)
            .map_err(|err| IntakeError::Persistence(format!("manifest write: {err}")))
    }

    fn bundle(
        &self,
        manifest: IntakeManifest,
        records: Vec<Map<String, Value>>,
        triggered_limit: Option<String>,
        quarantine_id: Option<String>,
    ) -> IntakeBundle {
        let result = IntakeResult {
            schema_version: SCHEMA_VERSION.to_string(),
            intake_request_id: self.id.clone(),
            artifact_id: manifest.artifact_id.clone(),
            source_reference: manifest.source_reference.clone(),
            source_type: self.request.source_type,
            detected_media_type: manifest.detected_media_type.clone(),
            declared_media_type: manifest.declared_media_type.clone(),
            measured_size: manifest.size_bytes,
            sha256: manifest.sha256.clone(),
            intake_timestamp: Utc::now(),
            parser_used: manifest.parser_name.clone(),
            validation_status: manifest.validation_status,
            quarantine_status: manifest.quarantine_status,
            lifecycle_state: self.lifecycle.state,
            warnings: manifest.warnings.clone(),
            errors: manifest.errors.clone(),
            quarantine_reason: manifest.quarantine_reason,
            triggered_limit,
            provenance: manifest.provenance.clone(),
            manifest_reference: Some(manifest.manifest_id.clone()),
            chain_of_custody_reference: manifest.chain_of_custody_reference.clone(),
            quarantine_id,
        };
        IntakeBundle {
            result,
            manifest,
            lifecycle: self.lifecycle.clone(),
            records,
        }
    }
}

/// Require every field without which no schema-valid record could be written.
fn validate_request(request: &IntakeRequest) -> Result<(), IntakeError> {
    request
        .authorization
        .validate()
        .map_err(IntakeError::Unauthorized)?;
    if request.collection_method.trim().is_empty() {
        return Err(IntakeError::MissingField("collection_method"));
    }
    for (field, value, max) in [
        ("source_reference", request.source_reference.as_str(), 2_048),
        (
            "declared_filename",
            request.declared_filename.as_str(),
            1_024,
        ),
        ("case_id", request.authorization.case_id.as_str(), 512),
        ("actor_id", request.authorization.actor_id.as_str(), 512),
    ] {
        if value.trim().is_empty() {
            return Err(IntakeError::MissingField(field));
        }
        if value.chars().count() > max {
            return Err(IntakeError::Malformed(format!(
                "{field} exceeds {max} characters"
            )));
        }
    }
    if declared_media_type(request).is_some_and(|media| media.chars().count() > 256) {
        return Err(IntakeError::Malformed(
            "declared_media_type exceeds 256 characters".into(),
        ));
    }
    Ok(())
}

fn declared_media_type(request: &IntakeRequest) -> Option<String> {
    request
        .declared_media_type
        .as_deref()
        .map(str::trim)
        .filter(|media| !media.is_empty())
        .map(str::to_string)
}

const fn custody_event(to: IntakeState) -> ChainEventType {
    match to {
        IntakeState::Preflight => ChainEventType::Received,
        IntakeState::TypeDetected => ChainEventType::Hashed,
        IntakeState::ManifestGenerated => ChainEventType::Validated,
        IntakeState::Accepted => ChainEventType::Imported,
        IntakeState::Quarantined => ChainEventType::Quarantined,
        IntakeState::Rejected => ChainEventType::Rejected,
        IntakeState::Received
        | IntakeState::Hashing
        | IntakeState::Validating
        | IntakeState::Parsing
        | IntakeState::Failed => ChainEventType::LifecycleTransition,
    }
}

/// Fit warnings to the schema, stating how many were left out.
fn bounded(mut warnings: Vec<String>) -> Vec<String> {
    let omitted = warnings.len().saturating_sub(MAX_WARNINGS);
    if omitted > 0 {
        warnings.truncate(MAX_WARNINGS - 1);
        warnings.push(format!("{} further warnings omitted", omitted + 1));
    }
    warnings.iter().map(|warning| clamp_text(warning)).collect()
}

fn provenance_map(request: &IntakeRequest) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "source".into(),
        Value::String(request.source_reference.clone()),
    );
    map.insert(
        "method".into(),
        Value::String(request.collection_method.clone()),
    );
    map.insert("recorded_at".into(), Value::String(Utc::now().to_rfc3339()));
    map.insert(
        "actor_id".into(),
        Value::String(request.authorization.actor_id.clone()),
    );
    map.insert(
        "case_id".into(),
        Value::String(request.authorization.case_id.clone()),
    );
    if let Some(notes) = &request.notes {
        map.insert("notes".into(), Value::String(notes.clone()));
    }
    map
}

fn declared_matches(declared: &str, detected: DetectedFormat) -> bool {
    let d = declared.to_ascii_lowercase();
    match detected {
        DetectedFormat::Json => d.contains("json"),
        DetectedFormat::Xml => d.contains("xml"),
        DetectedFormat::Csv => d.contains("csv") || d.contains("tsv"),
        DetectedFormat::Zip => d.contains("zip") || d.contains("compress"),
        DetectedFormat::Evtx => d.contains("evtx") || d.contains("ms-evtx"),
        DetectedFormat::Directory => d.contains("directory") || d.contains("folder"),
        DetectedFormat::Unknown => true,
    }
}

impl IntakeRequest {
    fn source_type_str(&self) -> &'static str {
        match self.source_type {
            SourceType::File => "file",
            SourceType::Archive => "archive",
            SourceType::Directory => "directory",
            SourceType::Bytes => "bytes",
        }
    }
}
