//! SQLite metadata persistence for the HideEyeSaw evidence vault.

use crate::encryption::EncryptionConfig;
use crate::error::VaultError;
use crate::types::{
    ChainOfCustodyEvent, DuplicateRelationship, EncryptionMetadata, IntegrityStatus,
    IntegrityVerificationResult, VaultLifecycle, VaultProvenance,
};
use hideeyesaw_domain::{Artifact, AuditEvent, EntityId, Evidence, Sha256Hex};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::path::Path;

/// Metadata database wrapping SQLite with safe transactional behavior.
pub struct MetadataStore {
    conn: Connection,
}

impl MetadataStore {
    /// Open (or create) the metadata database at `path`.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(path: &Path) -> Result<Self, VaultError> {
        let conn =
            Connection::open(path).map_err(|err| VaultError::Persistence(err.to_string()))?;
        let store = Self { conn };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    /// Open an in-memory metadata store (tests).
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open_in_memory() -> Result<Self, VaultError> {
        let conn =
            Connection::open_in_memory().map_err(|err| VaultError::Persistence(err.to_string()))?;
        let store = Self { conn };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    fn configure(&self) -> Result<(), VaultError> {
        self.conn
            .execute_batch(
                "
                PRAGMA foreign_keys = ON;
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = FULL;
                PRAGMA busy_timeout = 5000;
                ",
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    fn migrate(&self) -> Result<(), VaultError> {
        self.conn
            .execute_batch(
                r"
                CREATE TABLE IF NOT EXISTS vault_meta (
                    key TEXT PRIMARY KEY NOT NULL,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS content_objects (
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                    storage_reference TEXT NOT NULL,
                    canonical_artifact_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (sha256, size_bytes)
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                    media_type TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    vault_lifecycle TEXT NOT NULL,
                    integrity_status TEXT NOT NULL,
                    storage_reference TEXT,
                    duplicate_state TEXT NOT NULL DEFAULT 'unique',
                    canonical_artifact_id TEXT,
                    payload TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    encryption TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    imported_at TEXT NOT NULL,
                    verified_at TEXT,
                    sealed_at TEXT,
                    archived_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_artifacts_sha256 ON artifacts(sha256);

                CREATE TABLE IF NOT EXISTS evidence (
                    id TEXT PRIMARY KEY NOT NULL,
                    artifact_id TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY(artifact_id) REFERENCES artifacts(id)
                );

                CREATE TABLE IF NOT EXISTS chain_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    artifact_id TEXT,
                    evidence_id TEXT,
                    event_type TEXT NOT NULL,
                    previous_event_hash TEXT,
                    event_hash TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL,
                    action_timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_chain_artifact ON chain_events(artifact_id, seq);

                CREATE TABLE IF NOT EXISTS duplicates (
                    id TEXT PRIMARY KEY NOT NULL,
                    canonical_artifact_id TEXT NOT NULL,
                    duplicate_artifact_id TEXT NOT NULL UNIQUE,
                    state TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS integrity_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    verified_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incomplete_ingests (
                    id TEXT PRIMARY KEY NOT NULL,
                    temp_path TEXT,
                    declared_sha256 TEXT,
                    declared_size INTEGER,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS lifecycle_transitions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_id TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT,
                    at TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS chain_events_immutable_update
                BEFORE UPDATE ON chain_events
                BEGIN
                    SELECT RAISE(ABORT, 'chain-of-custody events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS chain_events_immutable_delete
                BEFORE DELETE ON chain_events
                BEGIN
                    SELECT RAISE(ABORT, 'chain-of-custody events cannot be deleted');
                END;

                CREATE TRIGGER IF NOT EXISTS sealed_artifact_immutable_update
                BEFORE UPDATE ON artifacts
                FOR EACH ROW
                WHEN OLD.vault_lifecycle = 'sealed'
                     AND NEW.vault_lifecycle = 'sealed'
                     AND NEW.payload != OLD.payload
                BEGIN
                    SELECT RAISE(ABORT, 'sealed artifact payload cannot be mutated');
                END;
                ",
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Begin a transaction.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn transaction(&mut self) -> Result<Transaction<'_>, VaultError> {
        self.conn
            .transaction()
            .map_err(|err| VaultError::Persistence(err.to_string()))
    }

    /// Persist encryption config (no secrets).
    ///
    /// # Errors
    /// Returns persistence/serialization errors.
    pub fn set_encryption_config(&self, config: &EncryptionConfig) -> Result<(), VaultError> {
        let value = serde_json::to_string(config)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO vault_meta(key, value) VALUES('encryption_config', ?1)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![value],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Load encryption config.
    ///
    /// # Errors
    /// Returns persistence/serialization errors.
    pub fn get_encryption_config(&self) -> Result<Option<EncryptionConfig>, VaultError> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'encryption_config'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        value
            .map(|text| {
                serde_json::from_str(&text)
                    .map_err(|err| VaultError::Serialization(err.to_string()))
            })
            .transpose()
    }

    /// Claim canonical ownership of a content digest inside a transaction.
    ///
    /// # Errors
    /// Returns [`VaultError::Conflict`] when another canonical owner already exists.
    pub fn claim_content_object_tx(
        tx: &Transaction<'_>,
        sha256: &Sha256Hex,
        size_bytes: u64,
        storage_reference: &str,
        canonical_artifact_id: EntityId,
        created_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), VaultError> {
        match tx.execute(
            "INSERT INTO content_objects(sha256, size_bytes, storage_reference, canonical_artifact_id, created_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                sha256.as_str(),
                size_bytes as i64,
                storage_reference,
                canonical_artifact_id.to_string(),
                created_at.to_rfc3339(),
            ],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(VaultError::Conflict(
                    "content object already claimed by canonical artifact".into(),
                ))
            }
            Err(err) => Err(VaultError::Persistence(err.to_string())),
        }
    }

    /// Insert an artifact metadata row inside a transaction.
    ///
    /// # Errors
    /// Returns persistence errors.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_artifact_tx(
        tx: &Transaction<'_>,
        artifact: &Artifact,
        vault_lifecycle: VaultLifecycle,
        integrity_status: IntegrityStatus,
        provenance: &VaultProvenance,
        encryption: Option<&EncryptionMetadata>,
        duplicate_state: &str,
        canonical_artifact_id: Option<EntityId>,
    ) -> Result<(), VaultError> {
        let payload = serde_json::to_string(artifact)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        let provenance_json = serde_json::to_string(provenance)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        let encryption_json = encryption
            .map(serde_json::to_string)
            .transpose()
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        tx.execute(
            "INSERT INTO artifacts(
                id, sha256, size_bytes, media_type, artifact_type, vault_lifecycle,
                integrity_status, storage_reference, duplicate_state, canonical_artifact_id,
                payload, provenance, encryption, created_at, updated_at, imported_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                artifact.id.to_string(),
                artifact.sha256.as_str(),
                artifact.size_bytes as i64,
                artifact.media_type,
                artifact.artifact_type.as_str(),
                vault_lifecycle.as_str(),
                integrity_status.as_str(),
                if artifact.storage_reference.is_empty() {
                    None
                } else {
                    Some(artifact.storage_reference.clone())
                },
                duplicate_state,
                canonical_artifact_id.map(|id| id.to_string()),
                payload,
                provenance_json,
                encryption_json,
                artifact.created_at.to_rfc3339(),
                artifact.updated_at.to_rfc3339(),
                provenance.imported_at.to_rfc3339(),
            ],
        )
        .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Find canonical artifact by sha256+size.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn find_canonical_by_digest(
        &self,
        sha256: &Sha256Hex,
        size_bytes: u64,
    ) -> Result<Option<Artifact>, VaultError> {
        let canonical_id: Option<String> = self
            .conn
            .query_row(
                "SELECT canonical_artifact_id FROM content_objects
                 WHERE sha256 = ?1 AND size_bytes = ?2",
                params![sha256.as_str(), size_bytes as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        if let Some(id) = canonical_id {
            let entity =
                EntityId::parse(&id).map_err(|err| VaultError::Validation(err.to_string()))?;
            return Ok(Some(self.get_artifact(entity)?));
        }
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM artifacts
                 WHERE sha256 = ?1 AND size_bytes = ?2
                   AND storage_reference IS NOT NULL
                   AND vault_lifecycle IN ('stored','verified','sealed','archived')
                   AND (canonical_artifact_id IS NULL OR canonical_artifact_id = id)
                 ORDER BY created_at ASC LIMIT 1",
                params![sha256.as_str(), size_bytes as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        payload
            .map(|text| {
                serde_json::from_str(&text)
                    .map_err(|err| VaultError::Serialization(err.to_string()))
            })
            .transpose()
    }

    /// Detect same-hash / different-size conflict.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn find_hash_size_conflict(
        &self,
        sha256: &Sha256Hex,
        size_bytes: u64,
    ) -> Result<Option<(u64, String)>, VaultError> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT size_bytes, id FROM artifacts
                 WHERE sha256 = ?1 AND size_bytes != ?2
                   AND storage_reference IS NOT NULL
                 LIMIT 1",
                params![sha256.as_str(), size_bytes as i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(row.map(|(size, id)| (size as u64, id)))
    }

    /// Get artifact by id.
    ///
    /// # Errors
    /// Returns not-found or persistence errors.
    pub fn get_artifact(&self, id: EntityId) -> Result<Artifact, VaultError> {
        let payload: String = self
            .conn
            .query_row(
                "SELECT payload FROM artifacts WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => {
                    VaultError::NotFound(format!("artifact {id}"))
                }
                other => VaultError::Persistence(other.to_string()),
            })?;
        serde_json::from_str(&payload).map_err(|err| VaultError::Serialization(err.to_string()))
    }

    /// Get vault lifecycle for artifact.
    ///
    /// # Errors
    /// Returns not-found errors.
    pub fn get_vault_lifecycle(&self, id: EntityId) -> Result<VaultLifecycle, VaultError> {
        let state: String = self
            .conn
            .query_row(
                "SELECT vault_lifecycle FROM artifacts WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => {
                    VaultError::NotFound(format!("artifact {id}"))
                }
                other => VaultError::Persistence(other.to_string()),
            })?;
        VaultLifecycle::parse(&state).map_err(VaultError::Validation)
    }

    /// Update vault lifecycle and payload.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn update_artifact_state(
        &self,
        artifact: &Artifact,
        vault_lifecycle: VaultLifecycle,
        integrity_status: IntegrityStatus,
    ) -> Result<(), VaultError> {
        let payload = serde_json::to_string(artifact)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        let now = artifact.updated_at.to_rfc3339();
        let changed = self
            .conn
            .execute(
                "UPDATE artifacts SET payload=?1, vault_lifecycle=?2, integrity_status=?3,
                 storage_reference=?4, updated_at=?5,
                 verified_at=CASE WHEN ?6 THEN ?5 ELSE verified_at END,
                 sealed_at=CASE WHEN ?7 THEN ?5 ELSE sealed_at END,
                 archived_at=CASE WHEN ?8 THEN ?5 ELSE archived_at END
                 WHERE id=?9",
                params![
                    payload,
                    vault_lifecycle.as_str(),
                    integrity_status.as_str(),
                    artifact.storage_reference,
                    now,
                    vault_lifecycle == VaultLifecycle::Verified,
                    vault_lifecycle == VaultLifecycle::Sealed,
                    vault_lifecycle == VaultLifecycle::Archived,
                    artifact.id.to_string(),
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        if changed == 0 {
            return Err(VaultError::NotFound(format!("artifact {}", artifact.id)));
        }
        Ok(())
    }

    /// Append a chain-of-custody event (append-only).
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn append_chain_event(&self, event: &ChainOfCustodyEvent) -> Result<(), VaultError> {
        Self::insert_chain(&self.conn, event)
    }

    /// Append chain event inside a transaction.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn append_chain_event_tx(
        tx: &Transaction<'_>,
        event: &ChainOfCustodyEvent,
    ) -> Result<(), VaultError> {
        Self::insert_chain(tx, event)
    }

    fn insert_chain(conn: &Connection, event: &ChainOfCustodyEvent) -> Result<(), VaultError> {
        let payload = serde_json::to_string(event)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        conn.execute(
            "INSERT INTO chain_events(
                event_id, artifact_id, evidence_id, event_type,
                previous_event_hash, event_hash, payload, action_timestamp
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                event.event_id.to_string(),
                event.artifact_id.map(|id| id.to_string()),
                event.evidence_id.map(|id| id.to_string()),
                event.event_type.as_str(),
                event.previous_event_hash.as_ref().map(Sha256Hex::as_str),
                event.event_hash.as_str(),
                payload,
                event.action_timestamp.to_rfc3339(),
            ],
        )
        .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Latest event hash for an artifact chain.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn latest_event_hash(
        &self,
        artifact_id: EntityId,
    ) -> Result<Option<Sha256Hex>, VaultError> {
        let hash: Option<String> = self
            .conn
            .query_row(
                "SELECT event_hash FROM chain_events
                 WHERE artifact_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![artifact_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        hash.map(|h| Sha256Hex::parse(&h).map_err(|e| VaultError::Validation(e.to_string())))
            .transpose()
    }

    /// Load ordered chain for an artifact.
    ///
    /// # Errors
    /// Returns persistence/serialization errors.
    pub fn load_chain(
        &self,
        artifact_id: EntityId,
    ) -> Result<Vec<ChainOfCustodyEvent>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM chain_events WHERE artifact_id = ?1 ORDER BY seq ASC")
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let rows = stmt
            .query_map(params![artifact_id.to_string()], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let mut events = Vec::new();
        for row in rows {
            let text = row.map_err(|err| VaultError::Persistence(err.to_string()))?;
            let event: ChainOfCustodyEvent = serde_json::from_str(&text)
                .map_err(|err| VaultError::Serialization(err.to_string()))?;
            events.push(event);
        }
        Ok(events)
    }

    /// Insert duplicate relationship.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn insert_duplicate(&self, rel: &DuplicateRelationship) -> Result<(), VaultError> {
        let payload =
            serde_json::to_string(rel).map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO duplicates(
                    id, canonical_artifact_id, duplicate_artifact_id, state,
                    sha256, size_bytes, payload, detected_at
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    rel.id.to_string(),
                    rel.canonical_artifact_id.to_string(),
                    rel.duplicate_artifact_id.to_string(),
                    rel.state.as_str(),
                    rel.sha256.as_str(),
                    rel.size_bytes as i64,
                    payload,
                    rel.detected_at.to_rfc3339(),
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// List duplicate relationships.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_duplicates(&self) -> Result<Vec<DuplicateRelationship>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM duplicates ORDER BY detected_at ASC")
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let text = row.map_err(|err| VaultError::Persistence(err.to_string()))?;
            out.push(
                serde_json::from_str(&text)
                    .map_err(|err| VaultError::Serialization(err.to_string()))?,
            );
        }
        Ok(out)
    }

    /// Record integrity verification result.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn insert_integrity_result(
        &self,
        result: &IntegrityVerificationResult,
    ) -> Result<(), VaultError> {
        let payload = serde_json::to_string(result)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO integrity_results(artifact_id, status, payload, verified_at)
                 VALUES (?1,?2,?3,?4)",
                params![
                    result.artifact_id.to_string(),
                    result.status.as_str(),
                    payload,
                    result.verified_at.to_rfc3339(),
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Persist audit event.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn insert_audit(&self, event: &AuditEvent) -> Result<(), VaultError> {
        let payload = serde_json::to_string(event)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO audit_events(payload) VALUES (?1)",
                params![payload],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Record lifecycle transition.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn record_lifecycle_transition(
        &self,
        artifact_id: EntityId,
        from: VaultLifecycle,
        to: VaultLifecycle,
        actor: &str,
        reason: Option<&str>,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), VaultError> {
        self.conn
            .execute(
                "INSERT INTO lifecycle_transitions(artifact_id, from_state, to_state, actor, reason, at)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    artifact_id.to_string(),
                    from.as_str(),
                    to.as_str(),
                    actor,
                    reason,
                    at.to_rfc3339(),
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Register incomplete ingest for recovery.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn register_incomplete_ingest(
        &self,
        id: EntityId,
        temp_path: Option<&str>,
        declared_sha256: Option<&str>,
        declared_size: Option<u64>,
        payload: &serde_json::Value,
    ) -> Result<(), VaultError> {
        let text = serde_json::to_string(payload)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO incomplete_ingests(id, temp_path, declared_sha256, declared_size, payload, created_at, status)
                 VALUES (?1,?2,?3,?4,?5,?6,'incomplete')",
                params![
                    id.to_string(),
                    temp_path,
                    declared_sha256,
                    declared_size.map(|v| v as i64),
                    text,
                    chrono::Utc::now().to_rfc3339(),
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Mark incomplete ingest resolved.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn resolve_incomplete_ingest(&self, id: EntityId, status: &str) -> Result<(), VaultError> {
        self.conn
            .execute(
                "UPDATE incomplete_ingests SET status = ?1 WHERE id = ?2",
                params![status, id.to_string()],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// List incomplete ingest ids.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_incomplete_ingests(&self) -> Result<Vec<(EntityId, String)>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, payload FROM incomplete_ingests WHERE status = 'incomplete'")
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, payload) = row.map_err(|err| VaultError::Persistence(err.to_string()))?;
            out.push((
                EntityId::parse(&id).map_err(|e| VaultError::Validation(e.to_string()))?,
                payload,
            ));
        }
        Ok(out)
    }

    /// Count artifacts.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn count_artifacts(&self) -> Result<u64, VaultError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(count as u64)
    }

    /// Count evidence.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn count_evidence(&self) -> Result<u64, VaultError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM evidence", [], |row| row.get(0))
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(count as u64)
    }

    /// List artifacts.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_artifacts(&self) -> Result<Vec<Artifact>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM artifacts ORDER BY created_at ASC")
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let text = row.map_err(|err| VaultError::Persistence(err.to_string()))?;
            out.push(
                serde_json::from_str(&text)
                    .map_err(|err| VaultError::Serialization(err.to_string()))?,
            );
        }
        Ok(out)
    }

    /// Upsert evidence metadata.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn upsert_evidence(&self, evidence: &Evidence) -> Result<(), VaultError> {
        let payload = serde_json::to_string(evidence)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO evidence(id, artifact_id, lifecycle_state, payload)
                 VALUES (?1,?2,?3,?4)
                 ON CONFLICT(id) DO UPDATE SET
                    lifecycle_state=excluded.lifecycle_state,
                    payload=excluded.payload",
                params![
                    evidence.id.to_string(),
                    evidence.artifact_id.to_string(),
                    evidence.lifecycle_state.as_str(),
                    payload
                ],
            )
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Get evidence by id.
    ///
    /// # Errors
    /// Returns not-found errors.
    pub fn get_evidence(&self, id: EntityId) -> Result<Evidence, VaultError> {
        let payload: String = self
            .conn
            .query_row(
                "SELECT payload FROM evidence WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => {
                    VaultError::NotFound(format!("evidence {id}"))
                }
                other => VaultError::Persistence(other.to_string()),
            })?;
        serde_json::from_str(&payload).map_err(|err| VaultError::Serialization(err.to_string()))
    }

    /// List evidence.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_evidence(&self) -> Result<Vec<Evidence>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM evidence ORDER BY id ASC")
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| VaultError::Persistence(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let text = row.map_err(|err| VaultError::Persistence(err.to_string()))?;
            out.push(
                serde_json::from_str(&text)
                    .map_err(|err| VaultError::Serialization(err.to_string()))?,
            );
        }
        Ok(out)
    }

    /// Get vault provenance for an artifact.
    ///
    /// # Errors
    /// Returns not-found errors.
    pub fn get_provenance(&self, id: EntityId) -> Result<VaultProvenance, VaultError> {
        let text: String = self
            .conn
            .query_row(
                "SELECT provenance FROM artifacts WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => {
                    VaultError::NotFound(format!("artifact {id}"))
                }
                other => VaultError::Persistence(other.to_string()),
            })?;
        serde_json::from_str(&text).map_err(|err| VaultError::Serialization(err.to_string()))
    }
}
