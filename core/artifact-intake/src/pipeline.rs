//! Unified secure artifact-intake pipeline.

use crate::detect::{detect_format, extension_of};
use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{
    csv::parse_csv, directory::parse_directory, evtx::parse_evtx, json::parse_json, xml::parse_xml,
    zip::parse_zip, ParseContext,
};
use crate::hash::{sha256_file, sha256_hex};
use crate::lifecycle::{IntakeLifecycle, IntakeState};
use crate::limits::IntakeLimits;
use crate::manifest::{base_manifest, IntakeManifest, ManifestKind};
use crate::path_safety::{ensure_under_root, object_kind, open_regular_nofollow, FsObjectKind};
use crate::quarantine::QuarantineStore;
use crate::types::{
    DetectedFormat, IntakeRequest, IntakeResult, IntegrityStatus, QuarantineStatus, SourceType,
    ValidationStatus,
};
use chrono::{DateTime, Utc};
use hideeyesaw_domain::{AuditEvent, AuditLog, AuditOutcome};
use hideeyesaw_policy::{
    content_scope, Action, AuthorizationServices, Caller, EnforcementPoint, ResourceAttributes,
    ResourceType,
};
use hideeyesaw_vault::redact_source_reference;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Runtime configuration for an intake session.
pub struct IntakeConfig {
    /// Resource limits.
    pub limits: IntakeLimits,
    /// Quarantine root (separate from trusted vault).
    pub quarantine_root: PathBuf,
    /// Temporary working root.
    pub temp_root: PathBuf,
    /// Optional vault root for accepted content storage.
    pub vault_root: Option<PathBuf>,
    /// Optional CSV delimiter override.
    pub csv_delimiter: Option<u8>,
    /// Subjects, policies, approvals and decision log of this workspace.
    pub authorization: AuthorizationServices,
}

impl IntakeConfig {
    /// Build config with production limits under a workspace root.
    ///
    /// Nobody can use the workspace until `<workspace>/authorization.db` is
    /// bootstrapped.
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
            vault_root: None,
            csv_delimiter: None,
            authorization: AuthorizationServices::open(workspace.join("authorization.db"))?,
        })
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
    authorize(request, config, audit)?;
    run(request, config, audit)
}

/// Check that the actor may add evidence to the declared case, before anything
/// is read from the source.
fn authorize(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<(), IntakeError> {
    request
        .authorization
        .validate()
        .map_err(IntakeError::Unauthorized)?;
    let caller = Caller {
        actor_id: request.authorization.actor_id.clone(),
        approval_id: request.authorization.approval_id.clone(),
    };
    let mut described = request.clone();
    described.authorization.approval_id = None;
    let resource = ResourceAttributes::new(
        ResourceType::Evidence,
        redact_source_reference(&request.source_reference),
        IntakeState::Received.as_str(),
        DateTime::UNIX_EPOCH,
    )
    .in_case(&request.authorization.case_id);
    let authorized = config.authorization.authorize(
        &caller,
        Action::EvidenceIngest,
        resource,
        &[content_scope(&json!(described))?],
        Action::EvidenceIngest.as_str(),
        EnforcementPoint::Intake,
    );
    if let Err(err) = authorized {
        audit.record(AuditEvent {
            actor_id: caller.actor_id,
            action: "intake.authorize".into(),
            occurred_at: Utc::now(),
            outcome: AuditOutcome::Denied,
            reason: Some(err.to_string()),
            job_id: None,
            correlation_id: None,
        });
        return Err(err.into());
    }
    Ok(())
}

fn run(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    let started = Instant::now();
    let intake_request_id = uuid::Uuid::now_v7().to_string();
    let mut lifecycle = IntakeLifecycle::new();
    let mut warnings: Vec<String> = Vec::new();
    let errors: Vec<String> = Vec::new();

    if request.collection_method.trim().is_empty() {
        return Err(IntakeError::MissingField("collection_method"));
    }
    lifecycle.transition(IntakeState::Preflight)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "preflight",
    )?;

    check_timeout(started, &config.limits)?;

    // Load bytes / path reference.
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
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut buf)
                .map_err(|err| IntakeError::Persistence(format!("read source failed: {err}")))?;
            // Revalidate size after read.
            if buf.len() as u64 != size {
                warnings.push(format!(
                    "size changed during read (meta={size}, read={})",
                    buf.len()
                ));
            }
            let len = buf.len() as u64;
            (buf, Some(path), len)
        }
        SourceType::Directory => {
            // Directory handled later without loading all bytes.
            (
                Vec::new(),
                Some(PathBuf::from(&request.source_reference)),
                0,
            )
        }
    };

    lifecycle.transition(IntakeState::Hashing)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "hashing",
    )?;
    check_timeout(started, &config.limits)?;

    let (sha256, measured_size, detected) = if request.source_type == SourceType::Directory {
        lifecycle.transition(IntakeState::TypeDetected)?;
        (None, 0, DetectedFormat::Directory)
    } else {
        let digest = sha256_hex(&bytes);
        let ext = extension_of(&request.declared_filename);
        let detected = detect_format(&bytes, ext);
        lifecycle.transition(IntakeState::TypeDetected)?;
        audit_transition(
            audit,
            &intake_request_id,
            &request.authorization.actor_id,
            "type_detected",
        )?;
        (
            Some(digest),
            measured_hint.max(bytes.len() as u64),
            detected,
        )
    };

    // Declared vs detected mismatch → quarantine when declared is present and conflicting.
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

    lifecycle.transition(IntakeState::Validating)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "validating",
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
        &intake_request_id,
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

    // Job-scoped temp dir; cleaned on success and error paths.
    let job_temp = config.temp_root.join(&intake_request_id);
    fs::create_dir_all(&job_temp)
        .map_err(|err| IntakeError::Persistence(format!("temp mkdir: {err}")))?;
    let cleanup = TempGuard(job_temp.clone());

    let ctx = ParseContext {
        limits: &config.limits,
        temp_root: &cleanup.0,
    };

    lifecycle.transition(IntakeState::Parsing)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "parsing",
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
            ensure_under_root(&root_canon, path)?;
            parse_directory(&root_canon, manifest, &ctx)?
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

    lifecycle.transition(IntakeState::ManifestGenerated)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "manifest_generated",
    )?;

    // Persist manifest under temp then move conceptually to manifests area via quarantine store path.
    let manifest_path = config
        .quarantine_root
        .join("manifests")
        .join(format!("{intake_request_id}.intake.json"));
    // Ensure manifests dir exists (quarantine store layout).
    QuarantineStore::open(&config.quarantine_root)?;
    let canonical = manifest
        .to_canonical_json()
        .map_err(IntakeError::Persistence)?;
    fs::write(&manifest_path, canonical)
        .map_err(|err| IntakeError::Persistence(format!("manifest write: {err}")))?;

    let artifact_id = uuid::Uuid::now_v7().to_string();
    manifest.artifact_id = Some(artifact_id.clone());
    manifest.integrity_status = if sha256.is_some() {
        IntegrityStatus::Verified
    } else {
        IntegrityStatus::Calculated
    };
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    manifest.warnings = warnings.clone();

    lifecycle.transition(IntakeState::Accepted)?;
    audit_transition(
        audit,
        &intake_request_id,
        &request.authorization.actor_id,
        "accepted",
    )?;

    // Optional vault hand-off for single-file accepted bytes.
    let mut chain_ref = None;
    if let Some(vault_root) = &config.vault_root {
        if request.source_type != SourceType::Directory && !bytes.is_empty() {
            match crate::vault_bridge::store_accepted_in_vault(
                vault_root,
                request,
                &artifact_id,
                &bytes,
                sha256.as_deref(),
                measured_size,
                detected.media_type(),
            ) {
                Ok(reference) => {
                    chain_ref = Some(reference);
                    manifest.chain_of_custody_reference = chain_ref.clone();
                }
                Err(err) => {
                    warnings.push(format!(
                        "vault store deferred: {err}; content accepted at intake layer only"
                    ));
                }
            }
        }
    }

    let result = IntakeResult {
        intake_request_id: intake_request_id.clone(),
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
        lifecycle,
        records,
    })
}

/// Run intake and route quarantine/reject outcomes through the quarantine store.
///
/// Always returns an [`IntakeBundle`] describing the attempt (accepted, quarantined, or rejected).
///
/// # Errors
/// Returns when the actor is not authorized, in which case the source is not
/// read, or when the failure cannot be recorded safely.
pub fn intake_with_recovery(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    authorize(request, config, audit)?;
    match run(request, config, audit) {
        Ok(bundle) => Ok(bundle),
        Err(err) => finalize_failure(request, config, audit, err),
    }
}

fn finalize_failure(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
    err: IntakeError,
) -> Result<IntakeBundle, IntakeError> {
    let intake_request_id = uuid::Uuid::now_v7().to_string();
    let reason = err
        .quarantine_reason()
        .unwrap_or(QuarantineReason::ParserFailure);
    let detail = err.to_string();
    let triggered = match &err {
        IntakeError::Quarantined { rule, .. } => rule.clone(),
        _ => None,
    };

    let mut lifecycle = IntakeLifecycle::new();
    let _ = lifecycle.transition(IntakeState::Preflight);
    let _ = lifecycle.transition(IntakeState::Failed);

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
            match sha256_file(path, config.limits.max_file_size_bytes) {
                Ok((digest, len)) => {
                    let bytes = fs::read(path).ok();
                    (Some(digest), Some(len), bytes)
                }
                Err(_) => (None, None, None),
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
        IntakeError::Quarantined { .. } => {
            if sha256.is_none() {
                // Cannot store without integrity metadata.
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
                    &request.authorization.case_id,
                    None,
                    bytes_opt.as_deref(),
                )?;
                (
                    QuarantineStatus::Pending,
                    Some(rec.quarantine_id),
                    ManifestKind::QuarantinedInput,
                    IntakeState::Quarantined,
                )
            }
        }
        _ => {
            let _ = lifecycle.transition(IntakeState::Failed);
            (
                QuarantineStatus::None,
                None,
                ManifestKind::RejectedInput,
                IntakeState::Failed,
            )
        }
    };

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

    audit.record(AuditEvent {
        actor_id: request.authorization.actor_id.clone(),
        action: format!("intake.{}", final_state.as_str()),
        occurred_at: Utc::now(),
        outcome: AuditOutcome::Denied,
        reason: Some(format!("{reason}: {detail}")),
        job_id: None,
        correlation_id: Some(intake_request_id.clone()),
    });

    lifecycle.state = final_state;
    let result = IntakeResult {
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
        lifecycle_state: final_state,
        warnings: Vec::new(),
        errors: vec![detail],
        quarantine_reason: Some(reason),
        triggered_limit: triggered,
        provenance: provenance_map(request),
        manifest_reference: Some(manifest.manifest_id.clone()),
        chain_of_custody_reference: None,
        quarantine_id,
    };

    Ok(IntakeBundle {
        result,
        manifest,
        lifecycle,
        records: Vec::new(),
    })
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

fn audit_transition(
    audit: &AuditLog,
    intake_request_id: &str,
    actor_id: &str,
    state: &str,
) -> Result<(), IntakeError> {
    audit.record(AuditEvent {
        actor_id: actor_id.to_string(),
        action: format!("intake.transition.{state}"),
        occurred_at: Utc::now(),
        outcome: AuditOutcome::Allowed,
        reason: None,
        job_id: None,
        correlation_id: Some(intake_request_id.to_string()),
    });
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
