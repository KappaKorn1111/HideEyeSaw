//! SQLite persistence with sealed-evidence immutability triggers.

use chrono::Utc;
use rusqlite::{params, Connection};
use serde_json::Value;

use crate::audit::{AuditEvent, AuditLog, AuditOutcome};
use crate::entities::{Evidence, EvidenceLifecycle};
use crate::error::DomainError;
use crate::ids::EntityId;
use crate::sealing::assert_sealed_immutable;

/// Evidence store backed by SQLite.
pub struct EvidenceStore {
    conn: Connection,
    audit: AuditLog,
}

impl EvidenceStore {
    /// Open an in-memory store (tests) or path-backed store.
    ///
    /// # Errors
    /// Returns persistence errors when SQLite setup fails.
    pub fn open_in_memory(audit: AuditLog) -> Result<Self, DomainError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        let store = Self { conn, audit };
        store.migrate()?;
        Ok(store)
    }

    /// Open a file-backed store.
    ///
    /// # Errors
    /// Returns persistence errors when SQLite setup fails.
    pub fn open(path: &str, audit: AuditLog) -> Result<Self, DomainError> {
        let conn =
            Connection::open(path).map_err(|err| DomainError::Persistence(err.to_string()))?;
        let store = Self { conn, audit };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), DomainError> {
        self.conn
            .execute_batch(
                r"
                CREATE TABLE IF NOT EXISTS evidence (
                    id TEXT PRIMARY KEY NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS evidence_immutable_update
                BEFORE UPDATE ON evidence
                FOR EACH ROW
                WHEN OLD.lifecycle_state = 'sealed'
                BEGIN
                    SELECT RAISE(ABORT, 'sealed evidence cannot be mutated');
                END;
                CREATE TRIGGER IF NOT EXISTS evidence_immutable_delete
                BEFORE DELETE ON evidence
                FOR EACH ROW
                WHEN OLD.lifecycle_state = 'sealed'
                BEGIN
                    SELECT RAISE(ABORT, 'sealed evidence cannot be deleted');
                END;
                ",
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        Ok(())
    }

    fn persist_audit(&self, event: &AuditEvent) -> Result<(), DomainError> {
        let payload = serde_json::to_string(event)
            .map_err(|err| DomainError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO evidence_audit(payload) VALUES (?1)",
                params![payload],
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Insert or replace an evidence record.
    ///
    /// Application checks reject sealed mutation before SQLite is asked to write.
    ///
    /// # Errors
    /// Application and DB layers reject sealed mutation.
    pub fn upsert(&self, evidence: &Evidence, actor_id: &str) -> Result<(), DomainError> {
        if let Ok(existing) = self.get(evidence.id) {
            if existing.lifecycle_state == EvidenceLifecycle::Sealed {
                assert_sealed_immutable(&existing, "mutate", actor_id, &self.audit)?;
            }
        }
        evidence.validate()?;
        let payload = serde_json::to_string(evidence)
            .map_err(|err| DomainError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO evidence(id, lifecycle_state, payload) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET lifecycle_state=excluded.lifecycle_state, payload=excluded.payload",
                params![
                    evidence.id.to_string(),
                    evidence.lifecycle_state.as_str(),
                    payload
                ],
            )
            .map_err(|err| {
                let event = AuditEvent {
                    actor_id: actor_id.to_string(),
                    action: "evidence.persist.upsert".into(),
                    occurred_at: Utc::now(),
                    outcome: AuditOutcome::Denied,
                    reason: Some(err.to_string()),
                    job_id: None,
                    correlation_id: None,
                };
                self.audit.record(event.clone());
                let _ = self.persist_audit(&event);
                DomainError::Persistence(err.to_string())
            })?;
        Ok(())
    }

    /// Fetch evidence by id.
    ///
    /// # Errors
    /// Returns persistence or serialization errors.
    pub fn get(&self, id: EntityId) -> Result<Evidence, DomainError> {
        let payload: String = self
            .conn
            .query_row(
                "SELECT payload FROM evidence WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        serde_json::from_str(&payload).map_err(|err| DomainError::Serialization(err.to_string()))
    }

    /// Attempt deletion (application and DB reject sealed records).
    ///
    /// # Errors
    /// Returns sealed immutability or persistence errors.
    pub fn delete(&self, id: EntityId, actor_id: &str) -> Result<(), DomainError> {
        let existing = self.get(id)?;
        assert_sealed_immutable(&existing, "delete", actor_id, &self.audit)?;
        self.conn
            .execute(
                "DELETE FROM evidence WHERE id = ?1",
                params![id.to_string()],
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Force a raw SQL update bypassing application checks (for proving DB triggers).
    ///
    /// # Errors
    /// Returns the SQLite abort when sealed.
    pub fn raw_update_payload_for_test(
        &self,
        id: EntityId,
        payload: &Value,
    ) -> Result<(), DomainError> {
        let text = serde_json::to_string(payload)
            .map_err(|err| DomainError::Serialization(err.to_string()))?;
        self.conn
            .execute(
                "UPDATE evidence SET payload = ?1 WHERE id = ?2",
                params![text, id.to_string()],
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Force a raw SQL delete bypassing application checks (for proving DB triggers).
    ///
    /// # Errors
    /// Returns the SQLite abort when sealed.
    pub fn raw_delete_for_test(&self, id: EntityId) -> Result<(), DomainError> {
        self.conn
            .execute(
                "DELETE FROM evidence WHERE id = ?1",
                params![id.to_string()],
            )
            .map_err(|err| DomainError::Persistence(err.to_string()))?;
        Ok(())
    }

    /// Borrow the audit log.
    #[must_use]
    pub const fn audit(&self) -> &AuditLog {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{Confidence, Metadata, Provenance, SchemaVersion};
    use crate::entities::{
        EvidenceLocation, EvidenceType, LocationKind, Observation, EVIDENCE_TYPE,
    };
    use crate::sealing::{build_correction, seal_evidence};
    use chrono::TimeZone;
    use std::collections::BTreeMap;

    fn sample_evidence(state: EvidenceLifecycle) -> Evidence {
        let ts = Utc.with_ymd_and_hms(2024, 6, 1, 12, 0, 0).unwrap();
        Evidence {
            id: EntityId::parse("018f1a2b-3c4d-7000-8000-000000000001").unwrap(),
            entity_type: EVIDENCE_TYPE.into(),
            schema_version: SchemaVersion::v1(),
            created_at: ts,
            updated_at: ts,
            lifecycle_state: state,
            labels: BTreeMap::from([("env".into(), "lab".into())]),
            metadata: Metadata::empty(),
            artifact_id: EntityId::parse("018f1a2b-3c4d-7000-8000-000000000002").unwrap(),
            evidence_type: EvidenceType::Event,
            location: EvidenceLocation {
                kind: LocationKind::EventId,
                value: "EVT-42".into(),
            },
            observed_at: ts,
            observation: Observation {
                summary: "Synthetic observation".into(),
                derived: false,
                details: None,
            },
            provenance: Provenance {
                source: "artifact:x".into(),
                method: "parser".into(),
                recorded_at: ts,
                actor_id: Some("tester".into()),
                notes: None,
            },
            confidence: Confidence::new(0.9).unwrap(),
            case_id: None,
            related_entity_ids: None,
            source_record_id: None,
            content_digest: None,
            redaction_status: None,
            supersedes_id: None,
            correction_reason: None,
            sealed_at: None,
            sealed_record_hash: None,
            previous_seal_hash: None,
        }
    }

    #[test]
    fn application_and_sqlite_reject_sealed_mutation_and_deletion() {
        let audit = AuditLog::new();
        let store = EvidenceStore::open_in_memory(audit.clone()).unwrap();
        let reviewed = sample_evidence(EvidenceLifecycle::Reviewed);
        let sealed_at = Utc.with_ymd_and_hms(2024, 6, 1, 12, 5, 0).unwrap();
        let sealed = seal_evidence(reviewed, "analyst-1", &audit, sealed_at).unwrap();
        store.upsert(&sealed, "analyst-1").unwrap();

        let mut tampered = sealed.clone();
        tampered.observation.summary = "tampered".into();
        assert!(store.upsert(&tampered, "analyst-1").is_err());
        assert!(store.delete(sealed.id, "analyst-1").is_err());

        assert!(store
            .raw_update_payload_for_test(sealed.id, &serde_json::json!({"hack": true}))
            .is_err());
        assert!(store.raw_delete_for_test(sealed.id).is_err());

        let events = audit.events();
        assert!(events.iter().any(
            |event| event.action == "evidence.mutate" && event.outcome == AuditOutcome::Denied
        ));
        assert!(events.iter().any(
            |event| event.action == "evidence.delete" && event.outcome == AuditOutcome::Denied
        ));

        let correction = build_correction(
            &sealed,
            EntityId::parse("018f1a2b-3c4d-7000-8000-000000000099").unwrap(),
            "clarify",
            Observation {
                summary: "corrected".into(),
                derived: false,
                details: None,
            },
            "analyst-1",
            &audit,
        )
        .unwrap();
        assert_eq!(correction.supersedes_id, Some(sealed.id));
        assert_eq!(
            store.get(sealed.id).unwrap().sealed_record_hash,
            sealed.sealed_record_hash
        );
        store.upsert(&correction, "analyst-1").unwrap();
        assert_eq!(store.get(correction.id).unwrap().id, correction.id);
    }

    #[test]
    fn unsealed_records_can_be_updated_and_deleted() {
        let audit = AuditLog::new();
        let store = EvidenceStore::open_in_memory(audit).unwrap();
        let mut evidence = sample_evidence(EvidenceLifecycle::Observed);
        store.upsert(&evidence, "analyst-1").unwrap();
        evidence.observation.summary = "updated".into();
        store.upsert(&evidence, "analyst-1").unwrap();
        assert_eq!(
            store.get(evidence.id).unwrap().observation.summary,
            "updated"
        );
        store.delete(evidence.id, "analyst-1").unwrap();
        assert!(store.get(evidence.id).is_err());
    }
}
