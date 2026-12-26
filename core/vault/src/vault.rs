//! Local HideEyeSaw evidence vault operations.

use crate::blob::BlobStore;
use crate::chain::{
    build_chain_event, export_chain_report, identify_break, rebuild_read_only_index,
    validate_chain, ChainValidationReport,
};
use crate::encryption::{
    decrypt_aead, encrypt_aead, encryption_required, EncryptionConfig, KeyProvider,
};
use crate::error::VaultError;
use crate::lifecycle::assert_vault_transition;
use crate::metadata::MetadataStore;
use crate::path_safety::{normalize_relative, resolve_under_root};
use crate::provenance::{build_vault_provenance, to_domain_provenance, validate_vault_provenance};
use crate::types::{
    ActorType, ChainEventType, CommandResult, DuplicateRelationship, DuplicateState,
    EncryptionMetadata, EncryptionMode, EncryptionStatus, IntegrityStatus,
    IntegrityVerificationResult, TimestampQuality, ValueOrigin, VaultInspection, VaultLifecycle,
    VaultProvenance,
};
use chrono::Utc;
use hideeyesaw_domain::{
    Artifact, ArtifactKind, ArtifactLifecycle, ArtifactSourceType, AuditEvent, AuditLog,
    AuditOutcome, EntityId, Evidence, Metadata, Sha256Hex, ARTIFACT_TYPE, SCHEMA_VERSION,
};
use hideeyesaw_policy::{
    authorize_evidence_ingest, evaluate_fortress, AuthorizationServices, EnforcementPoint,
    FortressContext,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Approved source types for vault ingest.
fn source_authorized(source: ArtifactSourceType) -> bool {
    matches!(
        source,
        ArtifactSourceType::LocalImport
            | ArtifactSourceType::AuthorizedCollection
            | ArtifactSourceType::Generated
            | ArtifactSourceType::VirtualDevice
            | ArtifactSourceType::PhysicalDevice
            | ArtifactSourceType::TestFixture
    )
}

/// Ingest request (caller-supplied metadata; content provided separately).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestRequest {
    /// Original filename (metadata only).
    pub filename: String,
    /// Declared media type.
    pub media_type: String,
    /// Declared artifact type.
    pub artifact_type: ArtifactKind,
    /// Declared size (must match measured).
    pub size_bytes: u64,
    /// Declared SHA-256 (must match measured).
    pub sha256: Sha256Hex,
    /// Source type.
    pub source_type: ArtifactSourceType,
    /// Source reference (will be redacted).
    pub source_reference: String,
    /// Acquisition timestamp when known.
    pub acquired_at: Option<chrono::DateTime<Utc>>,
    /// Acquisition timestamp quality.
    pub acquired_at_quality: TimestampQuality,
    /// Collection method.
    pub collection_method: String,
    /// Collected by.
    pub collected_by: String,
    /// Authorization scope.
    pub authorization_scope: String,
    /// Acquisition tool.
    pub acquisition_tool: String,
    /// Tool version.
    pub acquisition_tool_version: String,
    /// Host reference.
    pub acquisition_host_reference: String,
    /// Actor performing ingest.
    pub actor_id: String,
    /// Actor type.
    pub actor_type: ActorType,
    /// Optional notes.
    pub notes: Option<String>,
    /// Optional labels.
    #[serde(default)]
    pub labels: hideeyesaw_domain::Labels,
}

/// Result of a successful or duplicate ingest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResult {
    /// Artifact metadata record.
    pub artifact: Artifact,
    /// Vault lifecycle after ingest.
    pub vault_lifecycle: VaultLifecycle,
    /// Duplicate classification.
    pub duplicate_state: DuplicateState,
    /// Canonical artifact when this is a duplicate.
    pub canonical_artifact_id: Option<EntityId>,
    /// Whether content bytes were newly stored.
    pub content_stored: bool,
}

/// Local evidence vault.
pub struct Vault {
    root: PathBuf,
    blobs: BlobStore,
    meta: MetadataStore,
    keys: Arc<dyn KeyProvider>,
    encryption: EncryptionConfig,
    audit: AuditLog,
    max_bytes: u64,
    /// Server-side authorization services (deny-by-default evaluator).
    auth: AuthorizationServices,
}

impl Vault {
    /// Initialize a new vault at `root` with encryption configuration.
    ///
    /// # Errors
    /// Returns validation, encryption, or persistence errors.
    pub fn initialize_vault(
        root: impl Into<PathBuf>,
        encryption: EncryptionConfig,
        keys: Arc<dyn KeyProvider>,
        audit: AuditLog,
        max_bytes: u64,
    ) -> Result<Self, VaultError> {
        encryption.validate()?;
        if encryption_required(&encryption) {
            // Fail closed if key unavailable when required.
            let _ = keys.obtain_key()?;
        }
        let root = root.into();
        let blobs = BlobStore::new(&root);
        blobs.initialize()?;
        let db_path = root.join("metadata").join("vault.db");
        let meta = MetadataStore::open(&db_path)?;
        meta.set_encryption_config(&encryption)?;
        let auth = AuthorizationServices::new();
        auth.install_baseline_lab_policies("vault-init")
            .map_err(|err| VaultError::PolicyDenied(err.to_string()))?;
        let vault = Self {
            root,
            blobs,
            meta,
            keys,
            encryption,
            audit,
            max_bytes,
            auth,
        };
        vault.audit_allowed("vault.initialize", "system", Some("vault initialized"))?;
        Ok(vault)
    }

    /// Open an existing vault.
    ///
    /// # Errors
    /// Returns persistence or encryption errors.
    pub fn open(
        root: impl Into<PathBuf>,
        keys: Arc<dyn KeyProvider>,
        audit: AuditLog,
        max_bytes: u64,
    ) -> Result<Self, VaultError> {
        let root = root.into();
        let blobs = BlobStore::new(&root);
        let db_path = root.join("metadata").join("vault.db");
        if !db_path.is_file() {
            return Err(VaultError::NotFound(
                "vault metadata database missing".into(),
            ));
        }
        let meta = MetadataStore::open(&db_path)?;
        let encryption = meta.get_encryption_config()?.ok_or_else(|| {
            VaultError::Encryption("vault missing encryption configuration".into())
        })?;
        encryption.validate()?;
        if encryption_required(&encryption) {
            let _ = keys.obtain_key()?;
        }
        let auth = AuthorizationServices::new();
        auth.install_baseline_lab_policies("vault-open")
            .map_err(|err| VaultError::PolicyDenied(err.to_string()))?;
        Ok(Self {
            root,
            blobs,
            meta,
            keys,
            encryption,
            audit,
            max_bytes,
            auth,
        })
    }

    /// Configure encryption (rejects silent downgrades).
    ///
    /// # Errors
    /// Returns downgrade or validation errors.
    pub fn configure_encryption(&mut self, next: EncryptionConfig) -> Result<(), VaultError> {
        next.validate()?;
        next.prevent_downgrade(&self.encryption)?;
        if encryption_required(&next) {
            let _ = self.keys.obtain_key()?;
        }
        self.meta.set_encryption_config(&next)?;
        self.encryption = next;
        self.audit_allowed(
            "vault.configure_encryption",
            "operator",
            Some("encryption configuration updated"),
        )?;
        Ok(())
    }

    /// Inspect vault summary.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn inspect_vault(&self) -> Result<VaultInspection, VaultError> {
        Ok(VaultInspection {
            vault_root: self.root.display().to_string(),
            initialized: true,
            artifact_count: self.meta.count_artifacts()?,
            evidence_count: self.meta.count_evidence()?,
            blob_count: self.blobs.count_blobs()?,
            incomplete_ingest_count: self.meta.list_incomplete_ingests()?.len() as u64,
            encryption_mode: self.encryption.encryption_mode,
            encryption_status: self.encryption.encryption_status,
            schema_version: SCHEMA_VERSION.to_string(),
        })
    }

    /// Ingest artifact bytes into the vault.
    ///
    /// # Errors
    /// Rejects missing/invalid integrity metadata (Fortress), policy failures, and I/O errors.
    pub fn ingest_artifact(
        &mut self,
        request: &IngestRequest,
        content: &[u8],
    ) -> Result<IngestResult, VaultError> {
        self.reject_missing_integrity(request, content.len() as u64)?;
        self.enforce_policy(request)?;

        let imported_at = Utc::now();
        let provenance = build_vault_provenance(
            request.source_type,
            &request.source_reference,
            &request.collection_method,
            &request.collected_by,
            &request.authorization_scope,
            &request.acquisition_tool,
            &request.acquisition_tool_version,
            &request.acquisition_host_reference,
            request.acquired_at,
            request.acquired_at_quality,
            ValueOrigin::Supplied,
            imported_at,
            None,
            request.notes.clone(),
        )?;
        validate_vault_provenance(&provenance)?;

        let incomplete_id = EntityId::new_v7();
        self.meta.register_incomplete_ingest(
            incomplete_id,
            None,
            Some(request.sha256.as_str()),
            Some(request.size_bytes),
            &json!({"filename": request.filename, "actor_id": request.actor_id}),
        )?;

        // Lifecycle: received → hashing → validating
        let mut lifecycle = VaultLifecycle::Received;
        self.transition_note(None, lifecycle, VaultLifecycle::Hashing, &request.actor_id)?;
        lifecycle = VaultLifecycle::Hashing;

        // Prepare content (encrypt when required) before hashing for storage identity.
        // Content-addressed identity is always over plaintext bytes (integrity of original).
        let plaintext_digest = Sha256Hex::hash_bytes(content);
        let measured_size = content.len() as u64;
        if measured_size != request.size_bytes {
            self.fail_incomplete(
                incomplete_id,
                &request.actor_id,
                "size mismatch",
                ChainEventType::IntegrityCheckFailed,
            )?;
            return Err(VaultError::IntegrityRejected(format!(
                "size mismatch: declared={} measured={measured_size}",
                request.size_bytes
            )));
        }
        if plaintext_digest != request.sha256 {
            self.fail_incomplete(
                incomplete_id,
                &request.actor_id,
                "hash mismatch",
                ChainEventType::IntegrityCheckFailed,
            )?;
            return Err(VaultError::IntegrityRejected(
                "hash mismatch before validated storage".into(),
            ));
        }

        self.transition_note(
            None,
            lifecycle,
            VaultLifecycle::Validating,
            &request.actor_id,
        )?;
        lifecycle = VaultLifecycle::Validating;

        // Conflict: same hash, different size already stored.
        if let Some((other_size, other_id)) = self
            .meta
            .find_hash_size_conflict(&plaintext_digest, measured_size)?
        {
            self.fail_incomplete(
                incomplete_id,
                &request.actor_id,
                "hash/size conflict",
                ChainEventType::IntegrityCheckFailed,
            )?;
            return Err(VaultError::Conflict(format!(
                "sha256 {} has conflicting size {other_size} on artifact {other_id}",
                plaintext_digest.as_str()
            )));
        }

        // Duplicate detection.
        if let Some(canonical) = self
            .meta
            .find_canonical_by_digest(&plaintext_digest, measured_size)?
        {
            return self.finish_duplicate_ingest(
                request,
                provenance,
                canonical,
                plaintext_digest,
                measured_size,
                incomplete_id,
            );
        }

        // Encrypt content for at-rest storage when required.
        if measured_size > self.max_bytes {
            self.fail_incomplete(
                incomplete_id,
                &request.actor_id,
                "resource limit",
                ChainEventType::IntegrityCheckFailed,
            )?;
            return Err(VaultError::ResourceLimit(format!(
                "content exceeds max_bytes={}",
                self.max_bytes
            )));
        }

        let (store_bytes, enc_meta) = self.prepare_stored_bytes(content, &plaintext_digest)?;

        let existed = self.blobs.exists(&plaintext_digest)?;
        // Store under plaintext digest path; blob bytes may be ciphertext.
        // We write ciphertext but name by plaintext hash for identity.
        let (stored_digest, _stored_size, storage_reference) = if existed {
            (
                plaintext_digest.clone(),
                measured_size,
                BlobStore::storage_reference(&plaintext_digest),
            )
        } else {
            // Write encrypted (or plaintext fixture) bytes to a temp path then place under
            // the plaintext digest layout. Hash of stored file may differ when encrypted;
            // CAS path uses plaintext digest as identity.
            self.store_under_plaintext_digest(&plaintext_digest, &store_bytes)?
        };

        if stored_digest != plaintext_digest {
            let _ = self.meta.resolve_incomplete_ingest(incomplete_id, "failed");
            return Err(VaultError::IntegrityMismatch(
                "storage placement digest mismatch".into(),
            ));
        }

        let now = Utc::now();
        let artifact_id = EntityId::new_v7();
        let artifact = Artifact {
            id: artifact_id,
            entity_type: ARTIFACT_TYPE.into(),
            schema_version: hideeyesaw_domain::SchemaVersion::v1(),
            created_at: now,
            updated_at: now,
            lifecycle_state: ArtifactLifecycle::Validated,
            labels: request.labels.clone(),
            metadata: Metadata::empty(),
            artifact_type: request.artifact_type,
            media_type: request.media_type.clone(),
            filename: request.filename.clone(),
            size_bytes: measured_size,
            sha256: plaintext_digest.clone(),
            source_type: request.source_type,
            source_reference: provenance.source_reference.clone(),
            acquired_at: provenance.acquired_at,
            storage_reference: storage_reference.clone(),
            provenance: to_domain_provenance(&provenance),
        };
        artifact.validate()?;

        // Fortress: storage_reference required after finalization.
        if artifact.storage_reference.is_empty() {
            return Err(VaultError::IntegrityRejected(
                "missing storage_reference after finalization".into(),
            ));
        }

        // Re-check duplicates after CAS write to close concurrent ingest races.
        if let Some(canonical) = self
            .meta
            .find_canonical_by_digest(&plaintext_digest, measured_size)?
        {
            return self.finish_duplicate_ingest(
                request,
                provenance,
                canonical,
                plaintext_digest,
                measured_size,
                incomplete_id,
            );
        }

        let tx = self.meta.transaction()?;
        match MetadataStore::claim_content_object_tx(
            &tx,
            &plaintext_digest,
            measured_size,
            &storage_reference,
            artifact_id,
            now,
        ) {
            Ok(()) => {}
            Err(VaultError::Conflict(_)) => {
                // Another writer claimed canonical ownership; roll back and record duplicate.
                drop(tx);
                let canonical = self
                    .meta
                    .find_canonical_by_digest(&plaintext_digest, measured_size)?
                    .ok_or_else(|| {
                        VaultError::Conflict(
                            "content claimed but canonical artifact missing".into(),
                        )
                    })?;
                return self.finish_duplicate_ingest(
                    request,
                    provenance,
                    canonical,
                    plaintext_digest,
                    measured_size,
                    incomplete_id,
                );
            }
            Err(err) => return Err(err),
        }
        MetadataStore::insert_artifact_tx(
            &tx,
            &artifact,
            VaultLifecycle::Stored,
            IntegrityStatus::Calculated,
            &provenance,
            enc_meta.as_ref(),
            DuplicateState::Unique.as_str(),
            None,
        )?;
        let event = build_chain_event(
            ChainEventType::Imported,
            Some(artifact_id),
            None,
            request.actor_type,
            &request.actor_id,
            now,
            "artifact imported into vault",
            Some(provenance.source_reference.clone()),
            Some(storage_reference.clone()),
            None,
            Metadata::empty(),
            None,
        )?;
        MetadataStore::append_chain_event_tx(&tx, &event)?;
        let event = build_chain_event(
            ChainEventType::Hashed,
            Some(artifact_id),
            None,
            ActorType::System,
            "vault",
            now,
            "sha256 calculated",
            None,
            None,
            Some(event.event_hash.clone()),
            Metadata::empty(),
            None,
        )?;
        MetadataStore::append_chain_event_tx(&tx, &event)?;
        let event = build_chain_event(
            ChainEventType::Stored,
            Some(artifact_id),
            None,
            ActorType::System,
            "vault",
            now,
            "content stored in CAS",
            None,
            Some(storage_reference),
            Some(event.event_hash),
            Metadata::empty(),
            None,
        )?;
        MetadataStore::append_chain_event_tx(&tx, &event)?;
        tx.commit()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;

        self.meta.record_lifecycle_transition(
            artifact_id,
            lifecycle,
            VaultLifecycle::Stored,
            &request.actor_id,
            Some("ingest complete"),
            now,
        )?;
        self.meta
            .resolve_incomplete_ingest(incomplete_id, "completed")?;
        self.audit_allowed(
            "vault.ingest_artifact",
            &request.actor_id,
            Some("ingest completed"),
        )?;

        let artifact = self.meta.get_artifact(artifact_id)?;
        Ok(IngestResult {
            artifact,
            vault_lifecycle: VaultLifecycle::Stored,
            duplicate_state: DuplicateState::Unique,
            canonical_artifact_id: None,
            content_stored: !existed,
        })
    }

    fn finish_duplicate_ingest(
        &mut self,
        request: &IngestRequest,
        provenance: VaultProvenance,
        canonical: Artifact,
        digest: Sha256Hex,
        size: u64,
        incomplete_id: EntityId,
    ) -> Result<IngestResult, VaultError> {
        let now = Utc::now();
        let artifact_id = EntityId::new_v7();
        let artifact = Artifact {
            id: artifact_id,
            entity_type: ARTIFACT_TYPE.into(),
            schema_version: hideeyesaw_domain::SchemaVersion::v1(),
            created_at: now,
            updated_at: now,
            lifecycle_state: ArtifactLifecycle::Validated,
            labels: request.labels.clone(),
            metadata: Metadata::empty(),
            artifact_type: request.artifact_type,
            media_type: request.media_type.clone(),
            filename: request.filename.clone(),
            size_bytes: size,
            sha256: digest.clone(),
            source_type: request.source_type,
            source_reference: provenance.source_reference.clone(),
            acquired_at: provenance.acquired_at,
            storage_reference: canonical.storage_reference.clone(),
            provenance: to_domain_provenance(&provenance),
        };
        artifact.validate()?;

        let tx = self.meta.transaction()?;
        MetadataStore::insert_artifact_tx(
            &tx,
            &artifact,
            VaultLifecycle::Duplicate,
            IntegrityStatus::Verified,
            &provenance,
            None,
            DuplicateState::ExactDuplicate.as_str(),
            Some(canonical.id),
        )?;
        let event = build_chain_event(
            ChainEventType::Imported,
            Some(artifact_id),
            None,
            request.actor_type,
            &request.actor_id,
            now,
            "duplicate import attempt",
            Some(provenance.source_reference.clone()),
            Some(canonical.storage_reference.clone()),
            None,
            Metadata::empty(),
            None,
        )?;
        MetadataStore::append_chain_event_tx(&tx, &event)?;
        let event = build_chain_event(
            ChainEventType::DuplicateDetected,
            Some(artifact_id),
            None,
            ActorType::System,
            "vault",
            now,
            format!("exact duplicate of {}", canonical.id),
            None,
            None,
            Some(event.event_hash),
            Metadata::empty(),
            None,
        )?;
        MetadataStore::append_chain_event_tx(&tx, &event)?;
        tx.commit()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;

        let rel = DuplicateRelationship {
            id: EntityId::new_v7(),
            canonical_artifact_id: canonical.id,
            duplicate_artifact_id: artifact_id,
            state: DuplicateState::ExactDuplicate,
            sha256: digest,
            size_bytes: size,
            detected_at: now,
            schema_version: SCHEMA_VERSION.to_string(),
        };
        self.meta.insert_duplicate(&rel)?;
        self.meta
            .resolve_incomplete_ingest(incomplete_id, "completed_duplicate")?;
        self.audit_allowed(
            "vault.ingest_artifact.duplicate",
            &request.actor_id,
            Some("exact duplicate recorded"),
        )?;

        Ok(IngestResult {
            artifact: self.meta.get_artifact(artifact_id)?,
            vault_lifecycle: VaultLifecycle::Duplicate,
            duplicate_state: DuplicateState::ExactDuplicate,
            canonical_artifact_id: Some(canonical.id),
            content_stored: false,
        })
    }

    fn store_under_plaintext_digest(
        &self,
        plaintext_digest: &Sha256Hex,
        store_bytes: &[u8],
    ) -> Result<(Sha256Hex, u64, String), VaultError> {
        // Write to temp then rename into CAS path named by plaintext digest.
        let final_path = self.blobs.blob_path(plaintext_digest)?;
        if final_path.exists() {
            return Ok((
                plaintext_digest.clone(),
                store_bytes.len() as u64,
                BlobStore::storage_reference(plaintext_digest),
            ));
        }
        let tmp = self
            .blobs
            .root()
            .join("temporary")
            .join(format!("place-{}.part", EntityId::new_v7()));
        std::fs::write(&tmp, store_bytes)
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| VaultError::Persistence(err.to_string()))?;
        }
        match std::fs::rename(&tmp, &final_path) {
            Ok(()) => {}
            Err(_) if final_path.exists() => {
                let _ = std::fs::remove_file(&tmp);
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(VaultError::Persistence(err.to_string()));
            }
        }
        crate::path_safety::apply_sensitive_permissions(&final_path)?;
        Ok((
            plaintext_digest.clone(),
            store_bytes.len() as u64,
            BlobStore::storage_reference(plaintext_digest),
        ))
    }

    fn prepare_stored_bytes(
        &self,
        content: &[u8],
        digest: &Sha256Hex,
    ) -> Result<(Vec<u8>, Option<EncryptionMetadata>), VaultError> {
        if encryption_required(&self.encryption)
            || (self.encryption.encryption_enabled
                && self.encryption.encryption_mode == EncryptionMode::Optional)
        {
            let aad = format!("hideeyesaw:vault:blob:{}", digest.as_str());
            let (ct, meta) = encrypt_aead(self.keys.as_ref(), content, aad.as_bytes())?;
            Ok((ct, Some(meta)))
        } else if self.encryption.encryption_mode == EncryptionMode::DisabledForSyntheticFixtures
            && self.encryption.allow_plaintext_synthetic_fixtures
            && !self.encryption.production
        {
            Ok((
                content.to_vec(),
                Some(EncryptionMetadata {
                    encryption_enabled: false,
                    encryption_mode: EncryptionMode::DisabledForSyntheticFixtures,
                    algorithm_identifier: self.encryption.algorithm_identifier.clone(),
                    key_reference: self.encryption.key_reference.clone(),
                    key_provider: self.encryption.key_provider.clone(),
                    nonce_or_iv_metadata: None,
                    encrypted_at: None,
                    key_rotation_version: 0,
                    encryption_status: EncryptionStatus::FixturePlaintext,
                }),
            ))
        } else {
            Err(VaultError::Encryption(
                "unencrypted sensitive content rejected when encryption is required".into(),
            ))
        }
    }

    /// Verify stored artifact integrity.
    ///
    /// # Errors
    /// Returns integrity or persistence errors. Never auto-repairs hashes.
    pub fn verify_artifact(
        &mut self,
        artifact_id: EntityId,
        actor_id: &str,
    ) -> Result<IntegrityVerificationResult, VaultError> {
        let artifact = self.meta.get_artifact(artifact_id)?;
        let lifecycle = self.meta.get_vault_lifecycle(artifact_id)?;
        if lifecycle.blocks_retrieval() {
            return Err(VaultError::IntegrityRejected(
                "artifact quarantined/rejected; review required".into(),
            ));
        }
        let path = self.blobs.verified_blob_path(&artifact.sha256)?;
        let stored =
            std::fs::read(&path).map_err(|err| VaultError::Persistence(err.to_string()))?;
        let plaintext = self.decrypt_stored(&artifact.sha256, &stored)?;
        let measured = Sha256Hex::hash_bytes(&plaintext);
        let measured_size = plaintext.len() as u64;
        let now = Utc::now();
        let status = if measured == artifact.sha256 && measured_size == artifact.size_bytes {
            IntegrityStatus::Verified
        } else {
            IntegrityStatus::Mismatch
        };
        let result = IntegrityVerificationResult {
            artifact_id,
            status,
            expected_sha256: artifact.sha256.clone(),
            measured_sha256: Some(measured),
            expected_size_bytes: artifact.size_bytes,
            measured_size_bytes: Some(measured_size),
            verified_at: now,
            verified_by: actor_id.to_string(),
            details: None,
        };
        self.meta.insert_integrity_result(&result)?;
        let prev = self.meta.latest_event_hash(artifact_id)?;
        if status == IntegrityStatus::Verified {
            let event = build_chain_event(
                ChainEventType::IntegrityCheckPassed,
                Some(artifact_id),
                None,
                ActorType::Human,
                actor_id,
                now,
                "integrity verification passed",
                None,
                None,
                prev,
                Metadata::empty(),
                None,
            )?;
            self.meta.append_chain_event(&event)?;
            let mut updated = artifact;
            updated.updated_at = now;
            let from = lifecycle;
            assert_vault_transition(from, VaultLifecycle::Verified)?;
            self.meta.update_artifact_state(
                &updated,
                VaultLifecycle::Verified,
                IntegrityStatus::Verified,
            )?;
            self.meta.record_lifecycle_transition(
                artifact_id,
                from,
                VaultLifecycle::Verified,
                actor_id,
                Some("verified"),
                now,
            )?;
        } else {
            let event = build_chain_event(
                ChainEventType::IntegrityCheckFailed,
                Some(artifact_id),
                None,
                ActorType::Human,
                actor_id,
                now,
                "integrity verification failed",
                None,
                None,
                prev,
                Metadata::empty(),
                None,
            )?;
            self.meta.append_chain_event(&event)?;
            let mut updated = artifact;
            updated.updated_at = now;
            updated.lifecycle_state = ArtifactLifecycle::Quarantined;
            assert_vault_transition(lifecycle, VaultLifecycle::Quarantined)?;
            self.meta.update_artifact_state(
                &updated,
                VaultLifecycle::Quarantined,
                IntegrityStatus::Quarantined,
            )?;
            self.meta.record_lifecycle_transition(
                artifact_id,
                lifecycle,
                VaultLifecycle::Quarantined,
                actor_id,
                Some("integrity mismatch"),
                now,
            )?;
            return Err(VaultError::IntegrityMismatch(
                "hash or size mismatch; artifact quarantined".into(),
            ));
        }
        self.audit_allowed("vault.verify_artifact", actor_id, Some("verified"))?;
        Ok(result)
    }

    fn decrypt_stored(&self, digest: &Sha256Hex, stored: &[u8]) -> Result<Vec<u8>, VaultError> {
        if encryption_required(&self.encryption)
            || (self.encryption.encryption_enabled
                && stored.len() >= 28
                && self.encryption.encryption_mode != EncryptionMode::DisabledForSyntheticFixtures)
        {
            let aad = format!("hideeyesaw:vault:blob:{}", digest.as_str());
            decrypt_aead(self.keys.as_ref(), stored, aad.as_bytes())
        } else {
            Ok(stored.to_vec())
        }
    }

    /// Retrieve artifact plaintext content (audited).
    ///
    /// # Errors
    /// Blocks quarantined/rejected content and integrity failures.
    pub fn retrieve_artifact(
        &mut self,
        artifact_id: EntityId,
        actor_id: &str,
    ) -> Result<Vec<u8>, VaultError> {
        let artifact = self.meta.get_artifact(artifact_id)?;
        let lifecycle = self.meta.get_vault_lifecycle(artifact_id)?;
        if lifecycle.blocks_retrieval() {
            let prev = self.meta.latest_event_hash(artifact_id)?;
            let event = build_chain_event(
                ChainEventType::RetrievalFailed,
                Some(artifact_id),
                None,
                ActorType::Human,
                actor_id,
                Utc::now(),
                "retrieval blocked for quarantined/rejected artifact",
                None,
                None,
                prev,
                Metadata::empty(),
                None,
            )?;
            self.meta.append_chain_event(&event)?;
            return Err(VaultError::IntegrityRejected(
                "retrieval blocked until review".into(),
            ));
        }
        let path = self.blobs.verified_blob_path(&artifact.sha256)?;
        let stored =
            std::fs::read(&path).map_err(|err| VaultError::Persistence(err.to_string()))?;
        let plaintext = self.decrypt_stored(&artifact.sha256, &stored)?;
        if Sha256Hex::hash_bytes(&plaintext) != artifact.sha256 {
            return Err(VaultError::IntegrityMismatch(
                "stored content no longer matches recorded digest".into(),
            ));
        }
        let prev = self.meta.latest_event_hash(artifact_id)?;
        let event = build_chain_event(
            ChainEventType::Accessed,
            Some(artifact_id),
            None,
            ActorType::Human,
            actor_id,
            Utc::now(),
            "artifact content retrieved",
            None,
            None,
            prev,
            Metadata::empty(),
            None,
        )?;
        self.meta.append_chain_event(&event)?;
        self.audit_allowed("vault.retrieve_artifact", actor_id, Some("accessed"))?;
        Ok(plaintext)
    }

    /// Retrieve metadata only.
    ///
    /// # Errors
    /// Returns not-found errors.
    pub fn retrieve_metadata(&self, artifact_id: EntityId) -> Result<Artifact, VaultError> {
        self.meta.get_artifact(artifact_id)
    }

    /// List artifacts.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_artifacts(&self) -> Result<Vec<Artifact>, VaultError> {
        self.meta.list_artifacts()
    }

    /// List evidence.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_evidence(&self) -> Result<Vec<Evidence>, VaultError> {
        self.meta.list_evidence()
    }

    /// Locate duplicate relationships for a digest.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn locate_duplicate(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Vec<DuplicateRelationship>, VaultError> {
        Ok(self
            .meta
            .list_duplicates()?
            .into_iter()
            .filter(|rel| &rel.sha256 == sha256)
            .collect())
    }

    /// List all duplicates.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_duplicates(&self) -> Result<Vec<DuplicateRelationship>, VaultError> {
        self.meta.list_duplicates()
    }

    /// Create a chain-of-custody event.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn create_chain_event(
        &mut self,
        event_type: ChainEventType,
        artifact_id: Option<EntityId>,
        evidence_id: Option<EntityId>,
        actor_type: ActorType,
        actor_id: &str,
        reason: &str,
        source_reference: Option<String>,
        destination_reference: Option<String>,
    ) -> Result<crate::types::ChainOfCustodyEvent, VaultError> {
        let prev = match artifact_id {
            Some(id) => self.meta.latest_event_hash(id)?,
            None => None,
        };
        let event = build_chain_event(
            event_type,
            artifact_id,
            evidence_id,
            actor_type,
            actor_id,
            Utc::now(),
            reason,
            source_reference,
            destination_reference,
            prev,
            Metadata::empty(),
            None,
        )?;
        self.meta.append_chain_event(&event)?;
        Ok(event)
    }

    /// Seal evidence linked to an artifact (domain sealing + vault lifecycle).
    ///
    /// # Errors
    /// Returns lifecycle or domain errors.
    pub fn seal_evidence(
        &mut self,
        evidence: Evidence,
        actor_id: &str,
    ) -> Result<Evidence, VaultError> {
        let artifact_id = evidence.artifact_id;
        let lifecycle = self.meta.get_vault_lifecycle(artifact_id)?;
        assert_vault_transition(lifecycle, VaultLifecycle::Sealed)?;
        let sealed = hideeyesaw_domain::seal_evidence(evidence, actor_id, &self.audit, Utc::now())?;
        self.meta.upsert_evidence(&sealed)?;
        let mut artifact = self.meta.get_artifact(artifact_id)?;
        artifact.lifecycle_state = ArtifactLifecycle::Sealed;
        artifact.updated_at = Utc::now();
        self.meta.update_artifact_state(
            &artifact,
            VaultLifecycle::Sealed,
            IntegrityStatus::Verified,
        )?;
        let prev = self.meta.latest_event_hash(artifact_id)?;
        let event = build_chain_event(
            ChainEventType::Sealed,
            Some(artifact_id),
            Some(sealed.id),
            ActorType::Human,
            actor_id,
            Utc::now(),
            "evidence sealed",
            None,
            None,
            prev,
            Metadata::empty(),
            None,
        )?;
        self.meta.append_chain_event(&event)?;
        self.meta.record_lifecycle_transition(
            artifact_id,
            lifecycle,
            VaultLifecycle::Sealed,
            actor_id,
            Some("sealed"),
            Utc::now(),
        )?;
        Ok(sealed)
    }

    /// Export artifact package (encrypted when policy requires).
    ///
    /// # Errors
    /// Returns policy/encryption/persistence errors.
    pub fn export_evidence(
        &mut self,
        artifact_id: EntityId,
        actor_id: &str,
        justification: &str,
        dest_relative: &str,
    ) -> Result<PathBuf, VaultError> {
        if justification.trim().is_empty() {
            return Err(VaultError::PolicyDenied(
                "export requires justification".into(),
            ));
        }
        let rel = normalize_relative(dest_relative)?;
        let dest = resolve_under_root(&self.root.join("exports"), &rel)?;
        let content = self.retrieve_artifact(artifact_id, actor_id)?;
        let artifact = self.meta.get_artifact(artifact_id)?;
        let package = json!({
            "schema_version": SCHEMA_VERSION,
            "artifact": artifact,
            "exported_at": Utc::now(),
            "exported_by": actor_id,
            "justification": justification,
        });
        let meta_bytes = serde_json::to_vec_pretty(&package)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| VaultError::Persistence(err.to_string()))?;
        }
        if encryption_required(&self.encryption) {
            let aad = b"hideeyesaw:vault:export";
            let mut combined = Vec::new();
            combined.extend_from_slice(&(meta_bytes.len() as u64).to_le_bytes());
            combined.extend_from_slice(&meta_bytes);
            combined.extend_from_slice(&content);
            let (ct, _) = encrypt_aead(self.keys.as_ref(), &combined, aad)?;
            std::fs::write(&dest, ct).map_err(|err| VaultError::Persistence(err.to_string()))?;
        } else if self.encryption.allow_plaintext_synthetic_fixtures && !self.encryption.production
        {
            std::fs::write(&dest, content)
                .map_err(|err| VaultError::Persistence(err.to_string()))?;
        } else {
            return Err(VaultError::Encryption(
                "unencrypted export rejected by policy".into(),
            ));
        }
        let prev = self.meta.latest_event_hash(artifact_id)?;
        let event = build_chain_event(
            ChainEventType::Exported,
            Some(artifact_id),
            None,
            ActorType::Human,
            actor_id,
            Utc::now(),
            justification,
            None,
            Some(dest.display().to_string()),
            prev,
            Metadata::empty(),
            None,
        )?;
        self.meta.append_chain_event(&event)?;
        self.audit_allowed("vault.export_evidence", actor_id, Some(justification))?;
        Ok(dest)
    }

    /// Archive an artifact.
    ///
    /// # Errors
    /// Returns lifecycle errors.
    pub fn archive_artifact(
        &mut self,
        artifact_id: EntityId,
        actor_id: &str,
    ) -> Result<Artifact, VaultError> {
        let lifecycle = self.meta.get_vault_lifecycle(artifact_id)?;
        assert_vault_transition(lifecycle, VaultLifecycle::Archived)?;
        let mut artifact = self.meta.get_artifact(artifact_id)?;
        artifact.lifecycle_state = ArtifactLifecycle::Archived;
        artifact.updated_at = Utc::now();
        self.meta.update_artifact_state(
            &artifact,
            VaultLifecycle::Archived,
            IntegrityStatus::Verified,
        )?;
        let prev = self.meta.latest_event_hash(artifact_id)?;
        let event = build_chain_event(
            ChainEventType::Archived,
            Some(artifact_id),
            None,
            ActorType::Human,
            actor_id,
            Utc::now(),
            "archived",
            None,
            None,
            prev,
            Metadata::empty(),
            None,
        )?;
        self.meta.append_chain_event(&event)?;
        Ok(artifact)
    }

    /// Validate chain of custody for an artifact.
    ///
    /// # Errors
    /// Returns persistence errors; broken chains are reported (not rewritten).
    pub fn validate_chain(
        &mut self,
        artifact_id: EntityId,
    ) -> Result<ChainValidationReport, VaultError> {
        let events = self.meta.load_chain(artifact_id)?;
        let report = validate_chain(&events);
        if !report.valid {
            let lifecycle = self.meta.get_vault_lifecycle(artifact_id)?;
            if lifecycle != VaultLifecycle::Quarantined {
                let mut artifact = self.meta.get_artifact(artifact_id)?;
                artifact.updated_at = Utc::now();
                artifact.lifecycle_state = ArtifactLifecycle::Quarantined;
                let _ = self.meta.update_artifact_state(
                    &artifact,
                    VaultLifecycle::Quarantined,
                    IntegrityStatus::Quarantined,
                );
            }
        }
        Ok(report)
    }

    /// Identify chain break.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn identify_break(
        &self,
        artifact_id: EntityId,
    ) -> Result<Option<(usize, String)>, VaultError> {
        Ok(identify_break(&self.meta.load_chain(artifact_id)?))
    }

    /// Export chain report JSON.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn export_chain_report(&self, artifact_id: EntityId) -> Result<Value, VaultError> {
        Ok(export_chain_report(&self.meta.load_chain(artifact_id)?))
    }

    /// Rebuild read-only chain index.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn rebuild_read_only_index(
        &self,
        artifact_id: EntityId,
    ) -> Result<Vec<(String, String)>, VaultError> {
        Ok(rebuild_read_only_index(&self.meta.load_chain(artifact_id)?))
    }

    /// Validate vault (read-only report).
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn validate_vault(&self) -> Result<Value, VaultError> {
        let mut issues = Vec::new();
        for artifact in self.meta.list_artifacts()? {
            let path = self.blobs.blob_path(&artifact.sha256)?;
            if !path.is_file() {
                issues.push(json!({
                    "artifact_id": artifact.id.to_string(),
                    "issue": "missing_content_object"
                }));
            }
            let chain = self.meta.load_chain(artifact.id)?;
            let report = validate_chain(&chain);
            if !report.valid {
                issues.push(json!({
                    "artifact_id": artifact.id.to_string(),
                    "issue": "broken_chain",
                    "detail": report.break_description,
                }));
            }
        }
        for (id, _) in self.meta.list_incomplete_ingests()? {
            issues.push(json!({
                "incomplete_ingest_id": id.to_string(),
                "issue": "incomplete_ingest"
            }));
        }
        Ok(json!({
            "ok": issues.is_empty(),
            "issues": issues,
            "inspection": self.inspect_vault()?,
        }))
    }

    /// Repair incomplete ingest explicitly (never guesses metadata).
    ///
    /// # Errors
    /// Returns incomplete-ingest errors when repair is unsafe.
    pub fn repair_incomplete_ingest(
        &mut self,
        incomplete_id: EntityId,
        actor_id: &str,
        action: &str,
    ) -> Result<Value, VaultError> {
        let items = self.meta.list_incomplete_ingests()?;
        let Some((_, payload)) = items.into_iter().find(|(id, _)| *id == incomplete_id) else {
            return Err(VaultError::NotFound(format!(
                "incomplete ingest {incomplete_id}"
            )));
        };
        match action {
            "discard" => {
                // Remove temp files only; never invent hashes.
                for tmp in self.blobs.list_temporary()? {
                    let _ = std::fs::remove_file(tmp);
                }
                self.meta
                    .resolve_incomplete_ingest(incomplete_id, "discarded")?;
                self.audit_allowed(
                    "vault.repair_incomplete_ingest.discard",
                    actor_id,
                    Some(&payload),
                )?;
                Ok(json!({"status":"discarded","id": incomplete_id.to_string()}))
            }
            "report" => Ok(json!({
                "status":"reported",
                "id": incomplete_id.to_string(),
                "payload": serde_json::from_str::<Value>(&payload).unwrap_or(json!({})),
                "note": "operator must re-ingest with complete integrity metadata; vault will not guess"
            })),
            other => Err(VaultError::Validation(format!(
                "unsupported repair action: {other}"
            ))),
        }
    }

    /// Upsert evidence metadata into the vault store.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn store_evidence(&mut self, evidence: &Evidence) -> Result<(), VaultError> {
        evidence.validate()?;
        self.meta.upsert_evidence(evidence)?;
        Ok(())
    }

    fn reject_missing_integrity(
        &self,
        request: &IngestRequest,
        measured_hint: u64,
    ) -> Result<(), VaultError> {
        if request.media_type.trim().is_empty() {
            return Err(VaultError::IntegrityRejected("missing media_type".into()));
        }
        if request.filename.trim().is_empty() {
            return Err(VaultError::IntegrityRejected("missing filename".into()));
        }
        if request.source_reference.trim().is_empty() {
            return Err(VaultError::IntegrityRejected("missing source".into()));
        }
        if !source_authorized(request.source_type) {
            return Err(VaultError::IntegrityRejected(
                "unapproved source type".into(),
            ));
        }
        if request.size_bytes == 0 && measured_hint == 0 {
            // zero-byte artifacts allowed if declared; still require size field present (u64).
        }
        let _ = Sha256Hex::parse(request.sha256.as_str())
            .map_err(|_| VaultError::IntegrityRejected("invalid SHA-256".into()))?;
        if SCHEMA_VERSION.is_empty() {
            return Err(VaultError::IntegrityRejected(
                "missing schema version".into(),
            ));
        }
        Ok(())
    }

    fn enforce_policy(&self, request: &IngestRequest) -> Result<(), VaultError> {
        let ctx = FortressContext {
            firmware_signed: true,
            hash_valid: Sha256Hex::parse(request.sha256.as_str()).is_ok(),
            hardware_compatible: true,
            rollback_ready: true,
            sandbox_isolation_enabled: true,
            human_approval_present: true,
            high_impact_action: false,
            provenance_present: !request.collection_method.trim().is_empty(),
            audit_enabled: true,
            prohibited_capability_requested: false,
        };
        let decision =
            evaluate_fortress(&ctx).map_err(|err| VaultError::PolicyDenied(err.to_string()))?;
        if !decision.allowed {
            return Err(VaultError::PolicyDenied(decision.reasons.join("; ")));
        }
        // Server-side ABAC authorization (deny-by-default). Client UI checks are never authoritative.
        authorize_evidence_ingest(
            &self.auth,
            &request.actor_id,
            request.actor_type.as_str(),
            &request.authorization_scope,
            None,
            "vault.ingest_artifact",
            EnforcementPoint::Vault,
        )
        .map_err(|err| VaultError::PolicyDenied(err.to_string()))?;
        Ok(())
    }

    fn transition_note(
        &self,
        artifact_id: Option<EntityId>,
        from: VaultLifecycle,
        to: VaultLifecycle,
        actor: &str,
    ) -> Result<(), VaultError> {
        assert_vault_transition(from, to)?;
        if let Some(id) = artifact_id {
            self.meta
                .record_lifecycle_transition(id, from, to, actor, None, Utc::now())?;
        }
        Ok(())
    }

    fn fail_incomplete(
        &mut self,
        incomplete_id: EntityId,
        actor_id: &str,
        reason: &str,
        event_type: ChainEventType,
    ) -> Result<(), VaultError> {
        self.meta
            .resolve_incomplete_ingest(incomplete_id, "failed")?;
        let event = build_chain_event(
            event_type,
            None,
            None,
            ActorType::System,
            actor_id,
            Utc::now(),
            reason,
            None,
            None,
            None,
            Metadata::empty(),
            None,
        )?;
        let _ = self.meta.append_chain_event(&event);
        self.audit_denied("vault.ingest_artifact", actor_id, Some(reason))?;
        Ok(())
    }

    fn audit_allowed(
        &self,
        action: &str,
        actor_id: &str,
        reason: Option<&str>,
    ) -> Result<(), VaultError> {
        let event = AuditEvent {
            actor_id: actor_id.to_string(),
            action: action.into(),
            occurred_at: Utc::now(),
            outcome: AuditOutcome::Allowed,
            reason: reason.map(str::to_string),
            job_id: None,
            correlation_id: None,
        };
        self.audit.record(event.clone());
        self.meta.insert_audit(&event)?;
        Ok(())
    }

    fn audit_denied(
        &self,
        action: &str,
        actor_id: &str,
        reason: Option<&str>,
    ) -> Result<(), VaultError> {
        let event = AuditEvent {
            actor_id: actor_id.to_string(),
            action: action.into(),
            occurred_at: Utc::now(),
            outcome: AuditOutcome::Denied,
            reason: reason.map(str::to_string),
            job_id: None,
            correlation_id: None,
        };
        self.audit.record(event.clone());
        self.meta.insert_audit(&event)?;
        Ok(())
    }

    /// Borrow audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    /// Encryption config in effect.
    #[must_use]
    pub const fn encryption_config(&self) -> &EncryptionConfig {
        &self.encryption
    }

    /// Vault root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Wrap a fallible vault operation as a structured command result.
#[must_use]
pub fn command_result(command: &str, result: Result<Value, VaultError>) -> CommandResult {
    match result {
        Ok(value) => CommandResult {
            ok: true,
            command: command.into(),
            result: Some(value),
            error: None,
            audit_event_id: None,
        },
        Err(err) => CommandResult {
            ok: false,
            command: command.into(),
            result: None,
            error: Some(err.to_structured()),
            audit_event_id: None,
        },
    }
}
