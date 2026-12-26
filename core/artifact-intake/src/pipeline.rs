//! Unified secure artifact-intake pipeline.

use crate::concurrency::IntakeJobPermit;
use crate::custody::IntakeCustodyLog;
use crate::detect::{detect_format, extension_of};
use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{
    csv::parse_csv, directory::parse_directory, evtx::parse_evtx, json::parse_json, xml::parse_xml,
    zip::parse_zip, ParseContext,
};
use crate::hash::sha256_hex;
use crate::lifecycle::{IntakeLifecycle, IntakeState};
use crate::limits::IntakeLimits;
use crate::manifest::{base_manifest, IntakeManifest, ManifestKind};
use crate::path_safety::{
    ensure_under_root, object_kind, open_regular_nofollow, read_regular_nofollow,
    sha256_regular_nofollow, FsObjectKind,
};
use crate::quarantine::QuarantineStore;
use crate::types::{
    DetectedFormat, IntakeRequest, IntakeResult, IntegrityStatus, QuarantineStatus, SourceType,
    ValidationStatus,
};
use crate::vault_bridge::VaultHandOff;
use chrono::Utc;
use hideeyesaw_domain::{AuditEvent, AuditLog, AuditOutcome, SCHEMA_VERSION};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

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

/// Execute the full intake flow for a request.
///
/// # Errors
/// Returns structured intake errors; quarantine/reject paths still produce manifests
/// via [`intake_with_recovery`].
pub fn intake(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    let _permit = IntakeJobPermit::acquire(&config.limits)?;
    let started = Instant::now();
    let intake_request_id = uuid::Uuid::now_v7().to_string();
    let mut lifecycle = IntakeLifecycle::new();
    let mut custody = IntakeCustodyLog::open(&config.quarantine_root)?;
    intake_inner(
        request,
        config,
        audit,
        &mut lifecycle,
        &mut custody,
        &intake_request_id,
        started,
    )
}

/// Run intake and route quarantine/reject outcomes through the quarantine store.
///
/// Always returns an [`IntakeBundle`] describing the attempt (accepted, quarantined, or rejected).
///
/// # Errors
/// Returns only when the failure cannot be recorded safely (e.g. missing auth fields).
pub fn intake_with_recovery(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    let _permit = IntakeJobPermit::acquire(&config.limits)?;
    let started = Instant::now();
    let intake_request_id = uuid::Uuid::now_v7().to_string();
    let mut lifecycle = IntakeLifecycle::new();
    let mut custody = IntakeCustodyLog::open(&config.quarantine_root)?;
    match intake_inner(
        request,
        config,
        audit,
        &mut lifecycle,
        &mut custody,
        &intake_request_id,
        started,
    ) {
        Ok(bundle) => Ok(bundle),
        Err(err) => finalize_failure(
            request,
            config,
            audit,
            &mut custody,
            intake_request_id,
            lifecycle,
            err,
        ),
    }
}

fn intake_inner(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
    lifecycle: &mut IntakeLifecycle,
    custody: &mut IntakeCustodyLog,
    intake_request_id: &str,
    started: Instant,
) -> Result<IntakeBundle, IntakeError> {
    let mut warnings: Vec<String> = Vec::new();
    let errors: Vec<String> = Vec::new();

    request
        .authorization
        .validate()
        .map_err(IntakeError::Unauthorized)?;
    if request.collection_method.trim().is_empty() {
        return Err(IntakeError::MissingField("collection_method"));
    }

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::Preflight,
    )?;
    check_timeout(started, &config.limits)?;

    let (bytes, source_path, measured_hint): (Vec<u8>, Option<PathBuf>, u64) = match request
        .source_type
    {
        SourceType::Bytes => {
            let Some(text) = &request.inline_utf8 else {
                return Err(IntakeError::MissingField("inline_utf8"));
            };
            let b = text.as_bytes().to_vec();
            if b.len() as u64 > config.limits.max_file_size_bytes {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::SizeLimitExceeded,
                    "inline bytes exceed max_file_size_bytes",
                    "max_file_size_bytes",
                ));
            }
            if b.len() as u64 > config.limits.max_memory_bytes {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::MemoryLimitExceeded,
                    "inline bytes exceed max_memory_bytes",
                    "max_memory_bytes",
                ));
            }
            let len = b.len() as u64;
            (b, None, len)
        }
        SourceType::File | SourceType::Archive => {
            let path = PathBuf::from(&request.source_reference);
            if let Some(root) = &request.authorization.authorized_root {
                let root = PathBuf::from(root);
                ensure_under_root(&root, &path)?;
            }
            let kind = object_kind(&path)?;
            if kind == FsObjectKind::Symlink {
                return Err(IntakeError::quarantine(
                    QuarantineReason::UnsafeSymlink,
                    "source path is a symlink",
                ));
            }
            if kind == FsObjectKind::Special {
                return Err(IntakeError::quarantine(
                    QuarantineReason::SpecialFile,
                    "source path is a special file",
                ));
            }
            if kind == FsObjectKind::Dir {
                return Err(IntakeError::Malformed(
                    "file/archive source_type cannot be a directory; use directory".into(),
                ));
            }
            let (mut file, size) = open_regular_nofollow(&path)?;
            if size > config.limits.max_file_size_bytes {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::SizeLimitExceeded,
                    "file exceeds max_file_size_bytes",
                    "max_file_size_bytes",
                ));
            }
            if size > config.limits.max_memory_bytes {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::MemoryLimitExceeded,
                    "file exceeds max_memory_bytes for in-memory intake",
                    "max_memory_bytes",
                ));
            }
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut buf)
                .map_err(|err| IntakeError::Persistence(format!("read source failed: {err}")))?;
            if buf.len() as u64 != size {
                warnings.push(format!(
                    "size changed during read (meta={size}, read={})",
                    buf.len()
                ));
            }
            let len = buf.len() as u64;
            (buf, Some(path), len)
        }
        SourceType::Directory => (
            Vec::new(),
            Some(PathBuf::from(&request.source_reference)),
            0,
        ),
    };

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::Hashing,
    )?;
    check_timeout(started, &config.limits)?;

    let (sha256, measured_size, detected) = if request.source_type == SourceType::Directory {
        transition(
            lifecycle,
            custody,
            audit,
            intake_request_id,
            &request.authorization.actor_id,
            &request.source_reference,
            IntakeState::TypeDetected,
        )?;
        (None, 0, DetectedFormat::Directory)
    } else {
        let digest = sha256_hex(&bytes);
        let ext = extension_of(&request.declared_filename);
        let detected = detect_format(&bytes, ext);
        transition(
            lifecycle,
            custody,
            audit,
            intake_request_id,
            &request.authorization.actor_id,
            &request.source_reference,
            IntakeState::TypeDetected,
        )?;
        (
            Some(digest),
            measured_hint.max(bytes.len() as u64),
            detected,
        )
    };

    if let Some(declared) = &request.declared_media_type {
        if !declared.is_empty()
            && detected != DetectedFormat::Unknown
            && detected != DetectedFormat::Directory
            && !declared_matches(declared, detected)
        {
            return Err(IntakeError::quarantine(
                QuarantineReason::TypeMismatch,
                format!(
                    "declared media type {declared} does not match detected {}",
                    detected.media_type()
                ),
            ));
        }
    }

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::Validating,
    )?;
    check_timeout(started, &config.limits)?;

    if detected == DetectedFormat::Unknown && request.source_type != SourceType::Directory {
        return Err(IntakeError::quarantine(
            QuarantineReason::UnsupportedType,
            "unsupported or undetectable media type",
        ));
    }

    let provenance = provenance_map(request);
    let kind = if detected == DetectedFormat::Unknown {
        ManifestKind::SingleFile
    } else {
        ManifestKind::from_format(detected)
    };
    let mut manifest = base_manifest(
        intake_request_id,
        &request.source_reference,
        request.source_type_str(),
        &request.authorization.case_id,
        &request.declared_filename,
        &request.declared_filename.replace('\\', "/"),
        detected,
        request.declared_media_type.clone(),
        measured_size,
        sha256.clone(),
        request.acquired_at,
        provenance.clone(),
        kind,
    );

    let job_temp = config.temp_root.join(intake_request_id);
    fs::create_dir_all(&job_temp)
        .map_err(|err| IntakeError::Persistence(format!("temp mkdir: {err}")))?;
    let cleanup = TempGuard(job_temp.clone());

    let ctx = ParseContext::new(&config.limits, &cleanup.0, started);

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::Parsing,
    )?;
    check_timeout(started, &config.limits)?;

    let parse_outcome = match detected {
        DetectedFormat::Json => parse_json(&bytes, manifest, &ctx)?,
        DetectedFormat::Xml => parse_xml(&bytes, manifest, &ctx)?,
        DetectedFormat::Csv => parse_csv(&bytes, manifest, &ctx, config.csv_delimiter)?,
        DetectedFormat::Zip => parse_zip(
            &bytes,
            manifest,
            &ctx,
            request.authorization.allow_encrypted_archives,
        )?,
        DetectedFormat::Evtx => parse_evtx(&bytes, manifest, &ctx)?,
        DetectedFormat::Directory => {
            let Some(path) = source_path.as_ref() else {
                return Err(IntakeError::MissingField("source_reference"));
            };
            let Some(root) = request.authorization.authorized_root.as_ref() else {
                return Err(IntakeError::Unauthorized(
                    "directory intake requires authorization.authorized_root".into(),
                ));
            };
            let root = PathBuf::from(root);
            let root_canon = fs::canonicalize(&root).map_err(|err| {
                IntakeError::Unauthorized(format!("authorized_root invalid: {err}"))
            })?;
            let source_canon = ensure_under_root(&root_canon, path)?;
            let outcome = parse_directory(&root_canon, &source_canon, manifest, &ctx)?;
            // Chain-of-custody event per child (accepted path; rejects raise earlier).
            for child in &outcome.manifest.child_entries {
                let mut meta = Map::new();
                meta.insert(
                    "child_path".into(),
                    Value::String(child.normalized_member_path.clone()),
                );
                meta.insert("entry_type".into(), Value::String(child.entry_type.clone()));
                let _ = custody.record(
                    "directory_child_intake",
                    intake_request_id,
                    &request.authorization.actor_id,
                    "directory child ingested",
                    Some(&request.source_reference),
                    Some(&child.normalized_member_path),
                    meta,
                )?;
            }
            outcome
        }
        DetectedFormat::Unknown => {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsupportedType,
                "no parser for detected type",
            ));
        }
    };

    warnings.extend(parse_outcome.warnings.iter().cloned());
    manifest = parse_outcome.manifest;
    let records = parse_outcome.records;

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::ManifestGenerated,
    )?;

    QuarantineStore::open(&config.quarantine_root)?;
    persist_intake_manifest(&config.quarantine_root, intake_request_id, &manifest)?;

    let artifact_id = uuid::Uuid::now_v7().to_string();
    manifest.artifact_id = Some(artifact_id.clone());
    manifest.integrity_status = if sha256.is_some() {
        IntegrityStatus::Verified
    } else {
        IntegrityStatus::Calculated
    };

    // Optional vault hand-off — fail closed on store error (never accept with only a warning).
    let mut chain_ref = None;
    if let Some(vault) = &config.vault {
        if request.source_type != SourceType::Directory && !bytes.is_empty() {
            let reference = crate::vault_bridge::store_accepted_in_vault(
                vault,
                request,
                &artifact_id,
                &bytes,
                sha256.as_deref(),
                measured_size,
                detected.media_type(),
            )?;
            chain_ref = Some(reference);
            manifest.chain_of_custody_reference = chain_ref.clone();
        }
    }
    if chain_ref.is_none() {
        // Always retain an intake custody reference even without vault hand-off.
        let coc = custody.record(
            "intake_accepted",
            intake_request_id,
            &request.authorization.actor_id,
            "intake accepted",
            Some(&request.source_reference),
            None,
            Map::new(),
        )?;
        chain_ref = Some(coc);
        manifest.chain_of_custody_reference = chain_ref.clone();
    }

    transition(
        lifecycle,
        custody,
        audit,
        intake_request_id,
        &request.authorization.actor_id,
        &request.source_reference,
        IntakeState::Accepted,
    )?;

    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    manifest.warnings = warnings.clone();
    // Re-persist accepted manifest with artifact id / CoC.
    persist_intake_manifest(&config.quarantine_root, intake_request_id, &manifest)?;

    let result = IntakeResult {
        schema_version: SCHEMA_VERSION.to_string(),
        intake_request_id: intake_request_id.to_string(),
        artifact_id: Some(artifact_id),
        source_reference: request.source_reference.clone(),
        source_type: request.source_type,
        detected_media_type: detected.media_type().to_string(),
        declared_media_type: request.declared_media_type.clone(),
        measured_size,
        sha256,
        intake_timestamp: Utc::now(),
        parser_used: detected.parser_name().to_string(),
        validation_status: manifest.validation_status,
        quarantine_status: QuarantineStatus::None,
        lifecycle_state: lifecycle.state,
        warnings,
        errors,
        quarantine_reason: None,
        triggered_limit: None,
        provenance,
        manifest_reference: Some(manifest.manifest_id.clone()),
        chain_of_custody_reference: chain_ref,
        quarantine_id: None,
    };

    drop(cleanup);
    Ok(IntakeBundle {
        result,
        manifest,
        lifecycle: lifecycle.clone(),
        records,
    })
}

fn finalize_failure(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
    custody: &mut IntakeCustodyLog,
    intake_request_id: String,
    mut lifecycle: IntakeLifecycle,
    err: IntakeError,
) -> Result<IntakeBundle, IntakeError> {
    let reason = err
        .quarantine_reason()
        .unwrap_or(QuarantineReason::ParserFailure);
    let detail = err.to_string();
    let triggered = match &err {
        IntakeError::Quarantined { rule, .. } => rule.clone(),
        IntakeError::Timeout { .. } => Some("max_processing_time_seconds".into()),
        _ => None,
    };

    // Never follow symlinks when recovering bytes for quarantine.
    let (sha256, size, bytes_opt) = match request.source_type {
        SourceType::Bytes => {
            let b = request
                .inline_utf8
                .as_ref()
                .map(|s| s.as_bytes().to_vec())
                .unwrap_or_default();
            if b.is_empty() {
                (None, None, None)
            } else {
                let digest = sha256_hex(&b);
                let len = b.len() as u64;
                (Some(digest), Some(len), Some(b))
            }
        }
        SourceType::File | SourceType::Archive => {
            let path = Path::new(&request.source_reference);
            match object_kind(path) {
                Ok(FsObjectKind::Symlink) => {
                    // Record metadata only — do not reopen/follow into quarantine.
                    (None, None, None)
                }
                Ok(FsObjectKind::File) => {
                    match sha256_regular_nofollow(path, config.limits.max_file_size_bytes) {
                        Ok((digest, len)) => {
                            let bytes =
                                read_regular_nofollow(path, config.limits.max_file_size_bytes).ok();
                            (Some(digest), Some(len), bytes)
                        }
                        Err(_) => (None, None, None),
                    }
                }
                _ => (None, None, None),
            }
        }
        SourceType::Directory => (None, None, None),
    };

    let store = QuarantineStore::open(&config.quarantine_root)?;
    let (quarantine_status, quarantine_id, manifest_kind, final_state) = match &err {
        IntakeError::Rejected { .. } => (
            QuarantineStatus::Rejected,
            None,
            ManifestKind::RejectedInput,
            IntakeState::Rejected,
        ),
        IntakeError::Quarantined { .. } | IntakeError::Timeout { .. } => {
            if sha256.is_none() {
                (
                    QuarantineStatus::Rejected,
                    None,
                    ManifestKind::RejectedInput,
                    IntakeState::Rejected,
                )
            } else {
                let rec = store.store_pending(
                    &intake_request_id,
                    &request.source_reference,
                    sha256.as_deref(),
                    size,
                    request
                        .declared_media_type
                        .as_deref()
                        .unwrap_or("application/octet-stream"),
                    reason,
                    triggered.as_deref(),
                    &request.authorization.actor_id,
                    None,
                    bytes_opt.as_deref(),
                )?;
                let mut meta = Map::new();
                meta.insert(
                    "quarantine_id".into(),
                    Value::String(rec.quarantine_id.clone()),
                );
                meta.insert("reason".into(), Value::String(reason.as_str().to_string()));
                let _ = custody.record(
                    "quarantined",
                    &intake_request_id,
                    &request.authorization.actor_id,
                    &format!("quarantined: {reason}"),
                    Some(&request.source_reference),
                    Some(&format!("quarantine://{}", rec.quarantine_id)),
                    meta,
                )?;
                (
                    QuarantineStatus::Pending,
                    Some(rec.quarantine_id),
                    ManifestKind::QuarantinedInput,
                    IntakeState::Quarantined,
                )
            }
        }
        IntakeError::Vault(_) => {
            // Vault failure after parse — quarantine/reject with integrity failure.
            if let Some(digest) = sha256.as_deref() {
                let rec = store.store_pending(
                    &intake_request_id,
                    &request.source_reference,
                    Some(digest),
                    size,
                    request
                        .declared_media_type
                        .as_deref()
                        .unwrap_or("application/octet-stream"),
                    QuarantineReason::IntegrityFailure,
                    Some("vault_store"),
                    &request.authorization.actor_id,
                    None,
                    bytes_opt.as_deref(),
                )?;
                (
                    QuarantineStatus::Pending,
                    Some(rec.quarantine_id),
                    ManifestKind::QuarantinedInput,
                    IntakeState::Quarantined,
                )
            } else {
                (
                    QuarantineStatus::Rejected,
                    None,
                    ManifestKind::RejectedInput,
                    IntakeState::Failed,
                )
            }
        }
        _ => (
            QuarantineStatus::None,
            None,
            ManifestKind::RejectedInput,
            IntakeState::Failed,
        ),
    };

    // Transition through the lifecycle state machine (no raw overwrite).
    if !lifecycle.state.is_terminal() {
        // Prefer valid quarantine/reject transitions from the current active state.
        let target = final_state;
        if lifecycle.transition(target).is_err() {
            // Fall back: active → failed, or leave if already terminal.
            if lifecycle.state.is_active() {
                let _ = lifecycle.transition(IntakeState::Failed);
            }
        } else {
            let _ = custody.record_transition(
                &intake_request_id,
                &request.authorization.actor_id,
                lifecycle
                    .history
                    .last()
                    .map_or("received", |(f, _)| f.as_str()),
                target.as_str(),
                &request.source_reference,
            );
        }
    }

    let mut manifest = base_manifest(
        &intake_request_id,
        &request.source_reference,
        request.source_type_str(),
        &request.authorization.case_id,
        &request.declared_filename,
        &request.declared_filename.replace('\\', "/"),
        DetectedFormat::Unknown,
        request.declared_media_type.clone(),
        size.unwrap_or(0),
        sha256.clone(),
        request.acquired_at,
        provenance_map(request),
        manifest_kind,
    );
    manifest.validation_status = ValidationStatus::Failed;
    manifest.quarantine_status = quarantine_status;
    manifest.quarantine_reason = Some(reason);
    manifest.errors.push(detail.clone());
    if let Some(rule) = &triggered {
        manifest
            .format_metadata
            .insert("triggered_limit".into(), Value::String(rule.clone()));
    }

    let coc = custody.record(
        final_state.as_str(),
        &intake_request_id,
        &request.authorization.actor_id,
        &format!("{reason}: {detail}"),
        Some(&request.source_reference),
        quarantine_id
            .as_ref()
            .map(|id| format!("quarantine://{id}"))
            .as_deref(),
        Map::new(),
    )?;
    manifest.chain_of_custody_reference = Some(coc.clone());

    // Persist manifests for quarantined and rejected inputs as well as accepted ones.
    let _ = persist_intake_manifest(&config.quarantine_root, &intake_request_id, &manifest);

    audit.record(AuditEvent {
        actor_id: request.authorization.actor_id.clone(),
        action: format!("intake.{}", final_state.as_str()),
        occurred_at: Utc::now(),
        outcome: AuditOutcome::Denied,
        reason: Some(format!("{reason}: {detail}")),
        job_id: None,
        correlation_id: Some(intake_request_id.clone()),
    });

    let result = IntakeResult {
        schema_version: SCHEMA_VERSION.to_string(),
        intake_request_id,
        artifact_id: None,
        source_reference: request.source_reference.clone(),
        source_type: request.source_type,
        detected_media_type: "application/octet-stream".into(),
        declared_media_type: request.declared_media_type.clone(),
        measured_size: size.unwrap_or(0),
        sha256,
        intake_timestamp: Utc::now(),
        parser_used: "none".into(),
        validation_status: ValidationStatus::Failed,
        quarantine_status,
        lifecycle_state: lifecycle.state,
        warnings: Vec::new(),
        errors: vec![detail],
        quarantine_reason: Some(reason),
        triggered_limit: triggered,
        provenance: provenance_map(request),
        manifest_reference: Some(manifest.manifest_id.clone()),
        chain_of_custody_reference: Some(coc),
        quarantine_id,
    };

    Ok(IntakeBundle {
        result,
        manifest,
        lifecycle,
        records: Vec::new(),
    })
}

fn persist_intake_manifest(
    quarantine_root: &Path,
    intake_request_id: &str,
    manifest: &IntakeManifest,
) -> Result<(), IntakeError> {
    let manifest_path = quarantine_root
        .join("manifests")
        .join(format!("{intake_request_id}.intake.json"));
    let canonical = manifest
        .to_canonical_json()
        .map_err(IntakeError::Persistence)?;
    fs::write(&manifest_path, canonical)
        .map_err(|err| IntakeError::Persistence(format!("manifest write: {err}")))
}

fn transition(
    lifecycle: &mut IntakeLifecycle,
    custody: &mut IntakeCustodyLog,
    audit: &AuditLog,
    intake_request_id: &str,
    actor_id: &str,
    source_reference: &str,
    to: IntakeState,
) -> Result<(), IntakeError> {
    let from = lifecycle.state;
    lifecycle.transition(to)?;
    audit.record(AuditEvent {
        actor_id: actor_id.to_string(),
        action: format!("intake.transition.{}", to.as_str()),
        occurred_at: Utc::now(),
        outcome: AuditOutcome::Allowed,
        reason: None,
        job_id: None,
        correlation_id: Some(intake_request_id.to_string()),
    });
    let _ = custody.record_transition(
        intake_request_id,
        actor_id,
        from.as_str(),
        to.as_str(),
        source_reference,
    )?;
    Ok(())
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

fn check_timeout(started: Instant, limits: &IntakeLimits) -> Result<(), IntakeError> {
    if started.elapsed().as_secs() > limits.max_processing_time_seconds {
        return Err(IntakeError::Timeout {
            seconds: limits.max_processing_time_seconds,
        });
    }
    Ok(())
}

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
