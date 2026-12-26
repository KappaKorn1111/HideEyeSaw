//! Unified secure artifact-intake pipeline.

use crate::custody::{CustodyChain, CustodyDetails};
use crate::detect::{detect_format, extension_of};
use crate::error::{clip, IntakeError, QuarantineReason};
use crate::formats::{
    csv::parse_csv,
    directory::{enumerate, TreeEntry},
    evtx::parse_evtx,
    json::parse_json,
    xml::parse_xml,
    zip::parse_zip,
    ParseContext, ParseOutcome,
};
use crate::guard::{JobSlot, ResourceGuard};
use crate::hash::sha256_hex;
use crate::lifecycle::{assert_intake_transition, IntakeLifecycle, IntakeState};
use crate::limits::IntakeLimits;
use crate::manifest::{base_manifest, IntakeManifest, ManifestChildEntry, ManifestKind};
use crate::path_safety::normalize_relative;
use crate::quarantine::{write_atomic, QuarantineRequest, QuarantineStore};
use crate::source::{AuthorizedRoot, FsObjectKind};
use crate::types::{
    DetectedFormat, IntakeRequest, IntakeResult, IntegrityStatus, QuarantineStatus, SourceType,
    ValidationStatus,
};
use crate::vault_bridge::{open_vault, store_in_vault, AcceptedContent};
use chrono::{DateTime, Utc};
use hideeyesaw_domain::{AuditEvent, AuditLog, AuditOutcome};
use hideeyesaw_policy::{
    content_scope, Action, AuthorizationServices, EnforcementPoint, ResourceAttributes,
    ResourceType,
};
use hideeyesaw_vault::{redact_source_reference, ActorType, ChainEventType, KeyProvider, Vault};
use serde_json::{json, Map, Value};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;

// Bounds from the published schemas.
const MAX_REFERENCE_LEN: usize = 4_096;
const MAX_FILENAME_LEN: usize = 1_024;
const MAX_CASE_LEN: usize = 512;
const MAX_LABEL_LEN: usize = 256;

/// Runtime configuration for an intake session.
pub struct IntakeConfig {
    /// Resource limits.
    pub limits: IntakeLimits,
    /// Quarantine root (separate from trusted vault).
    pub quarantine_root: PathBuf,
    /// Temporary working root.
    pub temp_root: PathBuf,
    /// Normalized manifests, one per attempt and per accepted directory child.
    pub manifest_root: PathBuf,
    /// Chain-of-custody files, one per attempt.
    pub custody_root: PathBuf,
    /// Root of an existing, initialized vault. Nothing is accepted without one, and intake
    /// never creates one.
    pub vault_root: Option<PathBuf>,
    /// Key provider for the vault. Without one, vaults that require encryption cannot be opened.
    pub vault_keys: Option<Arc<dyn KeyProvider>>,
    /// Optional CSV delimiter override.
    pub csv_delimiter: Option<u8>,
    /// Subjects, policies, approvals and decision log of this workspace.
    pub authorization: AuthorizationServices,
}

impl IntakeConfig {
    /// Build config with production limits under a workspace root.
    ///
    /// Every intake is refused until the workspace's authorization database is bootstrapped.
    ///
    /// # Errors
    /// Returns persistence errors when directories cannot be created.
    pub fn under_workspace(workspace: impl Into<PathBuf>) -> Result<Self, IntakeError> {
        let workspace = workspace.into();
        fs::create_dir_all(&workspace)
            .map_err(|err| IntakeError::Persistence(format!("workspace: {err}")))?;
        let config = Self {
            authorization: AuthorizationServices::open(authorization_database(&workspace))?,
            limits: IntakeLimits::production(),
            quarantine_root: workspace.join("quarantine"),
            temp_root: workspace.join("temporary"),
            manifest_root: workspace.join("manifests"),
            custody_root: workspace.join("custody"),
            vault_root: None,
            vault_keys: None,
            csv_delimiter: None,
        };
        for dir in [
            &config.temp_root,
            &config.manifest_root,
            &config.custody_root,
        ] {
            fs::create_dir_all(dir)
                .map_err(|err| IntakeError::Persistence(format!("workspace: {err}")))?;
        }
        QuarantineStore::open(&config.quarantine_root)?;
        Ok(config)
    }

    /// Path of an attempt's custody chain.
    #[must_use]
    pub fn chain_path(&self, intake_request_id: &str) -> PathBuf {
        self.custody_root
            .join(format!("{intake_request_id}.chain.jsonl"))
    }

    /// Path of a saved manifest.
    #[must_use]
    pub fn manifest_path(&self, manifest_id: &str) -> PathBuf {
        self.manifest_root.join(format!("{manifest_id}.json"))
    }
}

/// Path of a workspace's authorization database.
#[must_use]
pub fn authorization_database(workspace: &Path) -> PathBuf {
    workspace.join("authorization.db")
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
    /// Normalized records of a single file (bounded). Empty for archives and directories.
    pub records: Vec<Map<String, Value>>,
}

/// Run the full intake flow.
///
/// Every outcome, including quarantine, rejection, and failure, is returned as a bundle and
/// recorded in a manifest, the audit log, and a chain-of-custody file.
///
/// # Errors
/// Returns an error only when the attempt could not be recorded.
pub fn intake(
    request: &IntakeRequest,
    config: &IntakeConfig,
    audit: &AuditLog,
) -> Result<IntakeBundle, IntakeError> {
    let mut job = Job::start(request, config, audit)?;
    match job.run() {
        Ok(bundle) => Ok(bundle),
        Err(err) => job.fail(&err),
    }
}

/// Content read once, through a validated descriptor or inline.
struct Content {
    bytes: Vec<u8>,
    sha256: String,
    format: DetectedFormat,
}

impl Content {
    fn new(bytes: Vec<u8>, name: &str) -> Self {
        Self {
            sha256: sha256_hex(&bytes),
            format: detect_format(&bytes, extension_of(name)),
            bytes,
        }
    }
}

/// What a finished attempt reports beyond its manifest.
#[derive(Default)]
struct Ending {
    quarantine_id: Option<String>,
    rule: Option<String>,
    records: Vec<Map<String, Value>>,
}

struct Job<'a> {
    request: &'a IntakeRequest,
    config: &'a IntakeConfig,
    audit: &'a AuditLog,
    id: String,
    actor: String,
    actor_type: ActorType,
    lifecycle: IntakeLifecycle,
    guard: ResourceGuard,
    chain: CustodyChain,
    normalized_path: String,
    /// Kept so that failure handling never reopens the source.
    content: Option<Content>,
    directory_id: Option<String>,
    children: Vec<ManifestChildEntry>,
    /// Set once the vault holds the content, even if a later step fails.
    stored_artifact: Option<String>,
}

impl<'a> Job<'a> {
    fn start(
        request: &'a IntakeRequest,
        config: &'a IntakeConfig,
        audit: &'a AuditLog,
    ) -> Result<Self, IntakeError> {
        let id = uuid::Uuid::now_v7().to_string();
        let actor = match request.authorization.actor_id.trim() {
            "" => "unidentified".to_string(),
            actor => clip(actor),
        };
        // An actor who is not registered is refused; the intake service records the attempt.
        let actor_type = config
            .authorization
            .subject(&request.authorization.actor_id)
            .map_or(ActorType::Service, |subject| subject.subject_type.into());
        let mut job = Self {
            request,
            config,
            audit,
            actor,
            actor_type,
            lifecycle: IntakeLifecycle::new(),
            guard: ResourceGuard::start(&config.limits),
            chain: CustodyChain::create(config.chain_path(&id))?,
            normalized_path: request.declared_filename.replace('\\', "/"),
            content: None,
            directory_id: None,
            children: Vec::new(),
            stored_artifact: None,
            id,
        };
        job.record(
            "intake.received",
            ChainEventType::Received,
            AuditOutcome::Allowed,
            None,
            CustodyDetails {
                source: Some(clip(&request.source_reference)).filter(|text| !text.is_empty()),
                ..CustodyDetails::default()
            },
        )?;
        Ok(job)
    }

    /// Record one event in both the audit log and the custody chain.
    ///
    /// `reason` is a reason code or rule name, never parser detail or content.
    fn record(
        &mut self,
        action: &str,
        event_type: ChainEventType,
        outcome: AuditOutcome,
        reason: Option<&str>,
        mut details: CustodyDetails,
    ) -> Result<(), IntakeError> {
        self.audit.record(AuditEvent {
            actor_id: self.actor.clone(),
            action: action.to_string(),
            occurred_at: Utc::now(),
            outcome,
            reason: reason.map(str::to_string),
            job_id: None,
            correlation_id: Some(self.id.clone()),
        });
        details
            .metadata
            .insert("intake_request_id".into(), self.id.clone().into());
        if let Some(reason) = reason {
            details.metadata.insert("reason".into(), reason.into());
        }
        self.chain
            .append(event_type, (self.actor_type, &self.actor), action, details)
            .map(|_| ())
    }

    fn advance(&mut self, to: IntakeState) -> Result<(), IntakeError> {
        // Once the vault holds the content, a late timeout must not disown it.
        if !matches!(to, IntakeState::Preflight | IntakeState::Accepted) {
            self.guard.check_time()?;
        }
        self.transition(to, AuditOutcome::Allowed, None, None)
    }

    fn transition(
        &mut self,
        to: IntakeState,
        outcome: AuditOutcome,
        reason: Option<&str>,
        destination: Option<String>,
    ) -> Result<(), IntakeError> {
        let from = self.lifecycle.state;
        self.lifecycle.transition(to)?;
        let sha256 = self.content.as_ref().map(|c| c.sha256.clone());
        let event_type = match to {
            IntakeState::TypeDetected if sha256.is_some() => ChainEventType::Hashed,
            IntakeState::ManifestGenerated => ChainEventType::Validated,
            IntakeState::Accepted => ChainEventType::Stored,
            IntakeState::Quarantined => ChainEventType::Quarantined,
            _ if reason == Some(QuarantineReason::IntegrityFailure.as_str()) => {
                ChainEventType::IntegrityCheckFailed
            }
            _ => ChainEventType::Annotated,
        };
        let mut metadata = Map::new();
        metadata.insert("from_state".into(), from.as_str().into());
        metadata.insert("to_state".into(), to.as_str().into());
        if let Some(sha256) = sha256 {
            metadata.insert("sha256".into(), sha256.into());
        }
        let destination = destination.or_else(|| {
            let id = self.stored_artifact.as_ref()?;
            Some(format!("vault://artifact/{id}"))
        });
        self.record(
            &format!("intake.transition.{to}"),
            event_type,
            outcome,
            reason,
            CustodyDetails {
                source: None,
                destination,
                metadata,
            },
        )
    }

    fn run(&mut self) -> Result<IntakeBundle, IntakeError> {
        self.advance(IntakeState::Preflight)?;
        self.check_request()?;
        self.authorize()?;
        let slot = JobSlot::acquire(
            &self.config.temp_root,
            self.config.limits.max_concurrent_intake_jobs,
        )?;
        let mut vault = open_vault(
            self.config.vault_root.as_deref(),
            self.config.vault_keys.clone(),
            self.audit,
            self.config.limits.max_file_size_bytes,
        )?;
        match self.request.source_type {
            SourceType::Directory => self.run_directory(&mut vault, slot.scratch()),
            _ => self.run_file(&mut vault, slot.scratch()),
        }
    }

    fn check_request(&self) -> Result<(), IntakeError> {
        let request = self.request;
        request
            .authorization
            .validate()
            .map_err(IntakeError::Unauthorized)?;
        for (name, value, max) in [
            (
                "source_reference",
                &request.source_reference,
                MAX_REFERENCE_LEN,
            ),
            (
                "declared_filename",
                &request.declared_filename,
                MAX_FILENAME_LEN,
            ),
            (
                "collection_method",
                &request.collection_method,
                MAX_LABEL_LEN,
            ),
            ("case_id", &request.authorization.case_id, MAX_CASE_LEN),
            ("actor_id", &request.authorization.actor_id, MAX_LABEL_LEN),
        ] {
            if value.trim().is_empty() {
                return Err(IntakeError::MissingField(name));
            }
            if value.len() > max {
                return Err(IntakeError::reject(
                    QuarantineReason::MalformedInput,
                    format!("{name} is longer than {max} bytes"),
                ));
            }
        }
        for (name, value, max) in [
            (
                "declared_media_type",
                &request.declared_media_type,
                MAX_LABEL_LEN,
            ),
            ("notes", &request.notes, MAX_REFERENCE_LEN),
        ] {
            if value.as_ref().is_some_and(|value| value.len() > max) {
                return Err(IntakeError::reject(
                    QuarantineReason::MalformedInput,
                    format!("{name} is longer than {max} bytes"),
                ));
            }
        }
        Ok(())
    }

    /// Check that the actor may add evidence to the declared case. Nothing has been read from
    /// the source yet, and nothing will be if this fails.
    fn authorize(&self) -> Result<(), IntakeError> {
        let scope = &self.request.authorization;
        let action = Action::EvidenceIngest;
        let resource = ResourceAttributes::new(
            ResourceType::Evidence,
            redact_source_reference(&self.request.source_reference),
            IntakeState::Received.as_str(),
            DateTime::UNIX_EPOCH,
        )
        .in_case(&scope.case_id);
        // An approval covers this exact request, except for the approval id it carries.
        let mut described = self.request.clone();
        described.authorization.approval_id = None;
        self.config.authorization.authorize(
            &scope.caller(),
            action,
            resource,
            &[content_scope(&json!(described))?],
            action.as_str(),
            EnforcementPoint::Intake,
        )?;
        Ok(())
    }

    fn open_root(&self) -> Result<AuthorizedRoot, IntakeError> {
        let root = self
            .request
            .authorization
            .authorized_root
            .as_deref()
            .ok_or_else(|| {
                IntakeError::Unauthorized("filesystem intake requires authorized_root".into())
            })?;
        AuthorizedRoot::open(Path::new(root))
    }

    fn check_size(&self, size: u64) -> Result<(), IntakeError> {
        let limits = &self.config.limits;
        for (max, rule) in [
            (limits.max_file_size_bytes, "max_file_size_bytes"),
            (
                limits.max_total_intake_size_bytes,
                "max_total_intake_size_bytes",
            ),
        ] {
            if size > max {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::SizeLimitExceeded,
                    format!("content exceeds {rule}"),
                    rule,
                ));
            }
        }
        self.guard.charge_memory(size)
    }

    fn load(&mut self) -> Result<Vec<u8>, IntakeError> {
        if self.request.source_type == SourceType::Bytes {
            let text = self
                .request
                .inline_utf8
                .as_ref()
                .ok_or(IntakeError::MissingField("inline_utf8"))?;
            self.normalized_path = normalize_relative(&self.request.declared_filename)?;
            self.check_size(text.len() as u64)?;
            return Ok(text.as_bytes().to_vec());
        }
        let root = self.open_root()?;
        let relative = root.relative(Path::new(&self.request.source_reference))?;
        self.normalized_path = relative.to_string_lossy().into_owned();
        let identity = root.identity(&relative)?;
        if identity.kind == FsObjectKind::File {
            self.check_size(identity.size)?;
        }
        let max = self.config.limits.max_file_size_bytes;
        root.read_file(&relative, Some(identity), max)
    }

    fn run_file(&mut self, vault: &mut Vault, scratch: &Path) -> Result<IntakeBundle, IntakeError> {
        let request = self.request;
        let bytes = self.load()?;
        self.advance(IntakeState::Hashing)?;
        let content = self
            .content
            .insert(Content::new(bytes, &request.declared_filename));
        let format = content.format;
        self.advance(IntakeState::TypeDetected)?;
        self.advance(IntakeState::Validating)?;
        if request.source_type == SourceType::Archive && format != DetectedFormat::Zip {
            return Err(IntakeError::quarantine(
                QuarantineReason::TypeMismatch,
                "source_type archive requires a ZIP archive",
            ));
        }
        check_type(request.declared_media_type.as_deref(), format)?;

        self.advance(IntakeState::Parsing)?;
        let manifest = self.manifest(ManifestKind::from_format(format));
        let Some(content) = &self.content else {
            return Err(IntakeError::MissingField("content"));
        };
        let ParseOutcome {
            manifest,
            records,
            warnings,
        } = self.parse(content, manifest, scratch)?;
        self.advance(IntakeState::ManifestGenerated)?;

        let Some(content) = &self.content else {
            return Err(IntakeError::MissingField("content"));
        };
        let artifact_id = store_in_vault(
            vault,
            request,
            AcceptedContent {
                filename: &request.declared_filename,
                source_reference: &request.source_reference,
                bytes: &content.bytes,
                sha256: &content.sha256,
                format,
            },
        )?;
        self.stored_artifact = Some(artifact_id.clone());
        self.accept(manifest, artifact_id, warnings, records)
    }

    fn accept(
        &mut self,
        manifest: IntakeManifest,
        artifact_id: String,
        warnings: Vec<String>,
        records: Vec<Map<String, Value>>,
    ) -> Result<IntakeBundle, IntakeError> {
        let manifest = accepted_manifest(manifest, artifact_id, warnings);
        self.save(&manifest)?;
        self.advance(IntakeState::Accepted)?;
        Ok(self.bundle(
            manifest,
            Ending {
                records,
                ..Ending::default()
            },
        ))
    }

    /// Parse content as data. A parser panic is contained and reported as a parser failure.
    fn parse(
        &self,
        content: &Content,
        manifest: IntakeManifest,
        scratch: &Path,
    ) -> Result<ParseOutcome, IntakeError> {
        let ctx = self.context(scratch);
        let bytes = &content.bytes;
        let parse = || match content.format {
            DetectedFormat::Json => parse_json(bytes, manifest, &ctx),
            DetectedFormat::Xml => parse_xml(bytes, manifest, &ctx),
            DetectedFormat::Csv => parse_csv(bytes, manifest, &ctx, self.config.csv_delimiter),
            DetectedFormat::Evtx => parse_evtx(bytes, manifest, &ctx),
            DetectedFormat::Zip => parse_zip(
                bytes,
                manifest,
                &ctx,
                self.request.authorization.allow_encrypted_archives,
            ),
            DetectedFormat::Directory | DetectedFormat::Unknown => Err(IntakeError::quarantine(
                QuarantineReason::UnsupportedType,
                "no parser for the detected type",
            )),
        };
        catch_unwind(AssertUnwindSafe(parse)).unwrap_or_else(|_| {
            Err(IntakeError::quarantine(
                QuarantineReason::ParserFailure,
                "parser stopped unexpectedly",
            ))
        })
    }

    fn context<'c>(&'c self, scratch: &'c Path) -> ParseContext<'c> {
        ParseContext {
            limits: &self.config.limits,
            guard: &self.guard,
            temp_root: scratch,
        }
    }

    fn run_directory(
        &mut self,
        vault: &mut Vault,
        scratch: &Path,
    ) -> Result<IntakeBundle, IntakeError> {
        let root = self.open_root()?;
        let start = root.relative(Path::new(&self.request.source_reference))?;
        self.normalized_path = if start.as_os_str().is_empty() {
            ".".into()
        } else {
            start.to_string_lossy().into_owned()
        };
        // Children are hashed one at a time while parsing; the tree itself has no digest.
        self.advance(IntakeState::Hashing)?;
        self.advance(IntakeState::TypeDetected)?;
        self.advance(IntakeState::Validating)?;
        check_type(
            self.request.declared_media_type.as_deref(),
            DetectedFormat::Directory,
        )?;
        let before = root.identity(&start)?;
        let entries = enumerate(&root, &start, &self.context(scratch))?;

        self.advance(IntakeState::Parsing)?;
        let directory_id = uuid::Uuid::now_v7().to_string();
        self.directory_id = Some(directory_id.clone());
        for entry in &entries {
            self.guard.check_time()?;
            let level = self.guard.memory();
            let child = self.intake_child(entry, &directory_id, &root, vault, scratch)?;
            self.guard.restore_memory(level);
            self.guard.charge_memory(child.cost())?;
            self.children.push(child);
        }

        let mut warnings = Vec::new();
        if root.identity(&start).ok() != Some(before) {
            warnings.push("directory changed during intake: .".to_string());
        }
        for entry in &entries {
            let is_dir = entry.identity.is_some_and(|i| i.kind == FsObjectKind::Dir);
            if is_dir && root.identity(&entry.root_relative).ok() != entry.identity {
                warnings.push(clip(&format!(
                    "directory changed during intake: {}",
                    entry.relative
                )));
            }
        }
        if warnings.len() > 200 {
            let hidden = warnings.len() - 200;
            warnings.truncate(200);
            warnings.push(format!("{hidden} more directories changed during intake"));
        }

        let count = |test: fn(&ManifestChildEntry) -> bool| {
            self.children.iter().filter(|child| test(child)).count()
        };
        let accepted = count(|child| child.artifact_id.is_some());
        let refused = count(|child| child.quarantine_reason.is_some());
        let ignored = count(|child| child.entry_type == "ignored");
        if accepted == 0 && refused > 0 {
            let reason = self.children.iter().find_map(|c| c.quarantine_reason);
            return Err(IntakeError::reject(
                reason.unwrap_or(QuarantineReason::MalformedInput),
                "no file in the directory was accepted",
            ));
        }
        if refused > 0 {
            warnings.push(format!("{refused} children were quarantined or rejected"));
        }
        if ignored > 0 {
            warnings.push(format!("{ignored} files ignored by documented rules"));
        }
        if accepted == 0 {
            warnings.push("directory contains no files to accept".into());
        }

        let size = self
            .children
            .iter()
            .filter(|child| child.artifact_id.is_some())
            .map(|child| child.measured_member_size)
            .sum();
        let mut manifest = self.manifest(ManifestKind::DirectoryTree);
        manifest.size_bytes = size;
        // Copied, not moved: a later failure must still be able to report the children.
        manifest.child_entries.clone_from(&self.children);
        let meta = &mut manifest.format_metadata;
        meta.insert("accepted_children".into(), json!(accepted));
        meta.insert("refused_children".into(), json!(refused));
        meta.insert("ignored_children".into(), json!(ignored));
        // The directory's own id groups its children; only the children are vault artifacts.
        meta.insert("artifact_id_is_logical".into(), json!(true));
        self.advance(IntakeState::ManifestGenerated)?;
        self.accept(manifest, directory_id, warnings, Vec::new())
    }

    /// Take in one directory entry. Problems with the entry are recorded on it; only
    /// timeouts and failures of HideEyeSaw's own storage stop the whole directory.
    fn intake_child(
        &mut self,
        entry: &TreeEntry,
        directory_id: &str,
        root: &AuthorizedRoot,
        vault: &mut Vault,
        scratch: &Path,
    ) -> Result<ManifestChildEntry, IntakeError> {
        let kind = entry.identity.map_or("unreadable", |i| i.kind.as_str());
        let mut child =
            ManifestChildEntry::new(entry.relative.clone(), entry.relative.clone(), kind);
        child.parent_artifact_id = Some(directory_id.to_string());
        if let Some(refusal) = &entry.refusal {
            return self.refuse_child(child, None, refusal);
        }
        if let Some(rule) = entry.ignored {
            child.entry_type = "ignored".into();
            child.warnings.push(format!("ignored by rule {rule}"));
            return Ok(child);
        }
        let Some(identity) = entry.identity.filter(|i| i.kind == FsObjectKind::File) else {
            child.validation_status = ValidationStatus::Passed;
            return Ok(child);
        };

        child.declared_member_size = identity.size;
        let max = self.config.limits.max_file_size_bytes;
        let read = self
            .check_size(identity.size)
            .and_then(|()| root.read_file(&entry.root_relative, entry.identity, max));
        let content = match read {
            Ok(bytes) => Content::new(bytes, &entry.relative),
            Err(IntakeError::Persistence(_)) => {
                let gone = IntakeError::quarantine(
                    QuarantineReason::IntegrityFailure,
                    "file could no longer be read",
                );
                return self.refuse_child(child, None, &gone);
            }
            Err(err) => return self.refuse_child(child, None, &err),
        };
        child.measured_member_size = content.bytes.len() as u64;
        child.member_sha256 = Some(content.sha256.clone());
        child.detected_media_type = Some(content.format.media_type().into());

        let manifest = self.child_manifest(&content, entry, directory_id);
        let outcome = match self.parse(&content, manifest, scratch) {
            Ok(outcome) => outcome,
            Err(err @ (IntakeError::Timeout { .. } | IntakeError::Persistence(_))) => {
                return Err(err)
            }
            Err(err) => return self.refuse_child(child, Some(&content), &err),
        };
        let reference = self.child_reference(entry);
        let artifact_id = store_in_vault(
            vault,
            self.request,
            AcceptedContent {
                filename: entry.relative.rsplit('/').next().unwrap_or_default(),
                source_reference: &reference,
                bytes: &content.bytes,
                sha256: &content.sha256,
                format: content.format,
            },
        )?;
        let manifest = accepted_manifest(outcome.manifest, artifact_id.clone(), outcome.warnings);
        self.save(&manifest)?;
        child.validation_status = manifest.validation_status;
        child.manifest_reference = Some(manifest.manifest_id);
        child.warnings = manifest.warnings;
        child.artifact_id = Some(artifact_id.clone());

        let mut metadata = Map::new();
        metadata.insert("sha256".into(), content.sha256.into());
        metadata.insert("parent_artifact_id".into(), directory_id.into());
        self.record(
            "intake.child.accepted",
            ChainEventType::Stored,
            AuditOutcome::Allowed,
            None,
            CustodyDetails {
                source: Some(clip(&reference)),
                destination: Some(format!("vault://artifact/{artifact_id}")),
                metadata,
            },
        )?;
        Ok(child)
    }

    fn refuse_child(
        &mut self,
        mut child: ManifestChildEntry,
        content: Option<&Content>,
        err: &IntakeError,
    ) -> Result<ManifestChildEntry, IntakeError> {
        let disposition = err.disposition();
        let reason = disposition
            .reason
            .unwrap_or(QuarantineReason::IntegrityFailure);
        let reference = clip(&format!(
            "{}/{}",
            self.request.source_reference, child.normalized_member_path
        ));
        child.validation_status = ValidationStatus::Failed;
        child.quarantine_reason = Some(reason);
        child.triggered_limit = disposition.rule;
        child.warnings.push(clip(&err.to_string()));

        let mut metadata = Map::new();
        if let Some(parent) = &child.parent_artifact_id {
            metadata.insert("parent_artifact_id".into(), parent.clone().into());
        }
        if let Some(rule) = &child.triggered_limit {
            metadata.insert("triggered_rule".into(), rule.clone().into());
        }
        let (action, event_type, destination) = if let Some(content) = content {
            metadata.insert("sha256".into(), content.sha256.clone().into());
            let id = self.quarantine(
                content,
                &reference,
                reason,
                child.triggered_limit.as_deref(),
                child.parent_artifact_id.as_deref(),
            )?;
            child.quarantine_status = QuarantineStatus::Pending;
            child.quarantine_id = Some(id.clone());
            (
                "intake.child.quarantined",
                ChainEventType::Quarantined,
                Some(format!("quarantine://{id}")),
            )
        } else {
            child.quarantine_status = QuarantineStatus::Rejected;
            ("intake.child.rejected", ChainEventType::Annotated, None)
        };
        self.record(
            action,
            event_type,
            AuditOutcome::Denied,
            Some(reason.as_str()),
            CustodyDetails {
                source: Some(reference),
                destination,
                metadata,
            },
        )?;
        Ok(child)
    }

    fn quarantine(
        &self,
        content: &Content,
        reference: &str,
        reason: QuarantineReason,
        rule: Option<&str>,
        parent: Option<&str>,
    ) -> Result<String, IntakeError> {
        QuarantineStore::open(&self.config.quarantine_root)?
            .store_pending(&QuarantineRequest {
                intake_request_id: &self.id,
                case_id: &self.request.authorization.case_id,
                actor: (self.actor_type, &self.actor),
                source_reference: reference,
                detected_type: content.format.media_type(),
                reason,
                triggered_rule: rule,
                parent_artifact_id: parent,
                content: &content.bytes,
            })
            .map(|record| record.quarantine_id)
    }

    /// Record a failed attempt. Content that was never read safely is rejected, not stored.
    fn fail(&mut self, err: &IntakeError) -> Result<IntakeBundle, IntakeError> {
        let disposition = err.disposition();
        let (reason, rule) = (disposition.reason, disposition.rule);
        let mut state = disposition.state;
        if state == IntakeState::Quarantined && self.content.is_none() {
            state = IntakeState::Rejected;
        }
        if assert_intake_transition(self.lifecycle.state, state).is_err() {
            state = IntakeState::Failed;
        }

        let mut quarantine_id = None;
        if let (IntakeState::Quarantined, Some(reason), Some(content)) =
            (state, reason, &self.content)
        {
            quarantine_id = Some(self.quarantine(
                content,
                &self.request.source_reference,
                reason,
                rule.as_deref(),
                None,
            )?);
        }

        let mut manifest = self.manifest(if state == IntakeState::Quarantined {
            ManifestKind::QuarantinedInput
        } else {
            ManifestKind::RejectedInput
        });
        manifest.child_entries = std::mem::take(&mut self.children);
        manifest.validation_status = ValidationStatus::Failed;
        manifest.quarantine_status = match state {
            IntakeState::Quarantined => QuarantineStatus::Pending,
            IntakeState::Rejected => QuarantineStatus::Rejected,
            _ => QuarantineStatus::None,
        };
        if reason == Some(QuarantineReason::IntegrityFailure) {
            manifest.integrity_status = IntegrityStatus::Failed;
        }
        manifest.quarantine_reason = reason;
        manifest.errors.push(clip(&err.to_string()));
        let meta = &mut manifest.format_metadata;
        if let Some(rule) = &rule {
            meta.insert("triggered_limit".into(), rule.clone().into());
        }
        if let IntakeError::ApprovalRequired(id) = err {
            meta.insert("approval_id".into(), id.clone().into());
        }
        if let Some(id) = &self.stored_artifact {
            meta.insert("stored_artifact_id".into(), id.clone().into());
        }
        if let Some(id) = &self.directory_id {
            meta.insert("directory_id".into(), id.clone().into());
        }
        self.save(&manifest)?;

        let code = match (reason, &rule) {
            (Some(reason), Some(rule)) => format!("{reason}: {rule}"),
            (Some(reason), None) => reason.to_string(),
            (None, _) => "internal_failure".to_string(),
        };
        self.transition(
            state,
            AuditOutcome::Denied,
            Some(&code),
            quarantine_id
                .as_ref()
                .map(|id| format!("quarantine://{id}")),
        )?;
        Ok(self.bundle(
            manifest,
            Ending {
                quarantine_id,
                rule,
                records: Vec::new(),
            },
        ))
    }

    fn manifest(&self, kind: ManifestKind) -> IntakeManifest {
        let request = self.request;
        let directory = request.source_type == SourceType::Directory;
        let mut manifest = base_manifest(
            &self.id,
            &fit(&request.source_reference, MAX_REFERENCE_LEN),
            request.source_type.as_str(),
            &fit(&request.authorization.case_id, MAX_CASE_LEN),
            &fit(&request.declared_filename, MAX_REFERENCE_LEN),
            &fit(&self.normalized_path, MAX_REFERENCE_LEN),
            match &self.content {
                Some(content) => content.format,
                None if directory => DetectedFormat::Directory,
                None => DetectedFormat::Unknown,
            },
            request
                .declared_media_type
                .as_deref()
                .filter(|media| !media.is_empty())
                .map(|media| fit(media, MAX_LABEL_LEN)),
            self.content.as_ref().map_or(0, |c| c.bytes.len() as u64),
            self.content.as_ref().map(|c| c.sha256.clone()),
            request.acquired_at,
            self.provenance(),
            kind,
        );
        manifest.chain_of_custody_reference = Some(format!("custody://{}", self.id));
        manifest
    }

    fn child_reference(&self, entry: &TreeEntry) -> String {
        format!("{}/{}", self.request.source_reference, entry.relative)
    }

    fn child_manifest(
        &self,
        content: &Content,
        entry: &TreeEntry,
        directory_id: &str,
    ) -> IntakeManifest {
        let mut manifest = base_manifest(
            &self.id,
            &fit(&self.child_reference(entry), MAX_REFERENCE_LEN),
            SourceType::File.as_str(),
            &self.request.authorization.case_id,
            entry.relative.rsplit('/').next().unwrap_or_default(),
            &fit(&entry.relative, MAX_REFERENCE_LEN),
            content.format,
            None,
            content.bytes.len() as u64,
            Some(content.sha256.clone()),
            self.request.acquired_at,
            self.provenance(),
            ManifestKind::from_format(content.format),
        );
        manifest.parent_artifact_id = Some(directory_id.to_string());
        manifest.chain_of_custody_reference = Some(format!("custody://{}", self.id));
        manifest
    }

    fn provenance(&self) -> Map<String, Value> {
        let request = self.request;
        let mut map = Map::new();
        for (key, value) in [
            ("source", &request.source_reference),
            ("method", &request.collection_method),
            ("actor_id", &request.authorization.actor_id),
            ("case_id", &request.authorization.case_id),
        ] {
            // A missing value stays missing.
            if !value.trim().is_empty() {
                map.insert(key.into(), fit(value, MAX_REFERENCE_LEN).into());
            }
        }
        if let Some(notes) = &request.notes {
            map.insert("notes".into(), fit(notes, MAX_REFERENCE_LEN).into());
        }
        map.insert("recorded_at".into(), Utc::now().to_rfc3339().into());
        map
    }

    fn save(&self, manifest: &IntakeManifest) -> Result<(), IntakeError> {
        let text = manifest
            .to_canonical_json()
            .map_err(IntakeError::Persistence)?;
        let path = self.config.manifest_path(&manifest.manifest_id);
        write_atomic(&path, text.as_bytes())
    }

    fn bundle(&self, manifest: IntakeManifest, ending: Ending) -> IntakeBundle {
        let result = IntakeResult {
            schema_version: manifest.schema_version.clone(),
            intake_request_id: self.id.clone(),
            artifact_id: manifest.artifact_id.clone(),
            source_reference: manifest.source_reference.clone(),
            source_type: self.request.source_type,
            detected_media_type: manifest.detected_media_type.clone(),
            declared_media_type: manifest.declared_media_type.clone(),
            measured_size: manifest.size_bytes,
            sha256: manifest.sha256.clone(),
            intake_timestamp: manifest.imported_at,
            parser_used: manifest.parser_name.clone(),
            validation_status: manifest.validation_status,
            quarantine_status: manifest.quarantine_status,
            lifecycle_state: self.lifecycle.state,
            warnings: manifest.warnings.clone(),
            errors: manifest.errors.clone(),
            quarantine_reason: manifest.quarantine_reason,
            triggered_limit: ending.rule,
            provenance: manifest.provenance.clone(),
            manifest_reference: Some(manifest.manifest_id.clone()),
            chain_of_custody_reference: manifest.chain_of_custody_reference.clone(),
            quarantine_id: ending.quarantine_id,
        };
        IntakeBundle {
            result,
            manifest,
            lifecycle: self.lifecycle.clone(),
            records: ending.records,
        }
    }
}

/// Complete a parsed manifest once its content is in the vault.
fn accepted_manifest(
    mut manifest: IntakeManifest,
    artifact_id: String,
    warnings: Vec<String>,
) -> IntakeManifest {
    if manifest.manifest_kind == ManifestKind::ZipArchive {
        for member in &mut manifest.child_entries {
            member.parent_artifact_id = Some(artifact_id.clone());
        }
    }
    if manifest.sha256.is_some() {
        manifest.integrity_status = IntegrityStatus::Verified;
    }
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    manifest.warnings = warnings;
    manifest.artifact_id = Some(artifact_id);
    manifest
}

/// Keep `text` within a schema length, marking any cut.
fn fit(text: &str, max: usize) -> String {
    if text.len() <= max {
        text.to_string()
    } else {
        clip(text)
    }
}

fn check_type(declared: Option<&str>, detected: DetectedFormat) -> Result<(), IntakeError> {
    if detected == DetectedFormat::Unknown {
        return Err(IntakeError::quarantine(
            QuarantineReason::UnsupportedType,
            "unsupported or undetectable media type",
        ));
    }
    let declared = declared.unwrap_or_default().to_ascii_lowercase();
    // A generic binary type claims nothing about the content.
    if declared.is_empty() || declared == "application/octet-stream" {
        return Ok(());
    }
    let markers: &[&str] = match detected {
        DetectedFormat::Json => &["json"],
        DetectedFormat::Xml => &["xml"],
        DetectedFormat::Csv => &["csv", "tab-separated"],
        DetectedFormat::Zip => &["zip"],
        DetectedFormat::Evtx => &["evtx"],
        DetectedFormat::Directory => &["directory"],
        DetectedFormat::Unknown => &[],
    };
    if markers.iter().any(|marker| declared.contains(marker)) {
        return Ok(());
    }
    Err(IntakeError::quarantine(
        QuarantineReason::TypeMismatch,
        format!(
            "declared media type does not match detected {}",
            detected.media_type()
        ),
    ))
}
