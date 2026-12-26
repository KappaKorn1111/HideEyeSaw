//! Evidence records, integrity verification, and access audit event types.

use chrono::{DateTime, Utc};
use hideeyesaw_artifact_intake::ArtifactRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors related to evidence integrity or access.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    /// Evidence identifier was empty.
    #[error("missing evidence_id")]
    MissingId,
    /// Integrity hash did not match stored content digest.
    #[error("integrity verification failed for evidence {evidence_id}")]
    IntegrityFailure {
        /// Evidence identifier that failed verification.
        evidence_id: String,
    },
    /// Access was denied by policy.
    #[error("access denied: {0}")]
    AccessDenied(String),
}

/// Classification of an evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// Raw acquired artifact.
    RawArtifact,
    /// Derived normalized extract.
    DerivedExtract,
    /// Analyst-authored note tied to evidence.
    AnalystNote,
    /// Firmware or update package under validation.
    FirmwarePackage,
}

/// Immutable evidence record wrapping an ingested artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// Stable evidence identifier.
    pub evidence_id: String,
    /// Classification.
    pub class: EvidenceClass,
    /// Linked artifact intake record.
    pub artifact: ArtifactRecord,
    /// Content integrity digest (SHA-256 hex) at seal time.
    pub integrity_sha256: String,
    /// Seal timestamp.
    pub sealed_at: DateTime<Utc>,
    /// Optional retention policy label.
    pub retention_policy: Option<String>,
}

/// Access audit action kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessAction {
    /// Evidence metadata viewed.
    ViewMetadata,
    /// Evidence content read.
    ReadContent,
    /// Evidence exported under authorization.
    Export,
    /// Integrity verification performed.
    VerifyIntegrity,
}

/// Access audit event captured for every evidence interaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessAuditEvent {
    /// Event identifier.
    pub event_id: String,
    /// Evidence accessed.
    pub evidence_id: String,
    /// Actor identity.
    pub actor_id: String,
    /// Action performed.
    pub action: AccessAction,
    /// Outcome (`allowed` or `denied`).
    pub outcome: String,
    /// UTC timestamp.
    pub occurred_at: DateTime<Utc>,
    /// Optional justification / ticket.
    pub justification: Option<String>,
}

impl EvidenceRecord {
    /// Seal an artifact into an evidence record.
    ///
    /// # Errors
    /// Returns [`EvidenceError::MissingId`] when `evidence_id` is empty.
    pub fn seal(
        evidence_id: impl Into<String>,
        class: EvidenceClass,
        artifact: ArtifactRecord,
        retention_policy: Option<String>,
    ) -> Result<Self, EvidenceError> {
        let evidence_id = evidence_id.into();
        if evidence_id.trim().is_empty() {
            return Err(EvidenceError::MissingId);
        }
        let integrity_sha256 = artifact.sha256.clone();
        Ok(Self {
            evidence_id,
            class,
            artifact,
            integrity_sha256,
            sealed_at: Utc::now(),
            retention_policy,
        })
    }

    /// Verify that provided content still matches the sealed integrity hash.
    ///
    /// # Errors
    /// Returns [`EvidenceError::IntegrityFailure`] on mismatch.
    pub fn verify_integrity(&self, content: &[u8]) -> Result<(), EvidenceError> {
        let digest = hex::encode(Sha256::digest(content));
        if digest != self.integrity_sha256 {
            return Err(EvidenceError::IntegrityFailure {
                evidence_id: self.evidence_id.clone(),
            });
        }
        Ok(())
    }
}

/// Record an access audit event.
#[must_use]
pub fn record_access(
    event_id: impl Into<String>,
    evidence_id: impl Into<String>,
    actor_id: impl Into<String>,
    action: AccessAction,
    allowed: bool,
    justification: Option<String>,
) -> AccessAuditEvent {
    AccessAuditEvent {
        event_id: event_id.into(),
        evidence_id: evidence_id.into(),
        actor_id: actor_id.into(),
        action,
        outcome: if allowed {
            "allowed".into()
        } else {
            "denied".into()
        },
        occurred_at: Utc::now(),
        justification,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hideeyesaw_artifact_intake::{intake_artifact, Provenance};

    fn sample_artifact() -> ArtifactRecord {
        let provenance = Provenance {
            collector_id: "analyst-1".into(),
            case_id: "CASE-001".into(),
            origin: "lab".into(),
            method: "manual-upload".into(),
            collected_at: Utc::now(),
        };
        intake_artifact("art-1", b"evidence-bytes", provenance, None, None).unwrap()
    }

    #[test]
    fn seals_and_verifies_integrity() {
        let artifact = sample_artifact();
        let evidence = EvidenceRecord::seal(
            "ev-1",
            EvidenceClass::RawArtifact,
            artifact,
            Some("retain-365d".into()),
        )
        .unwrap();
        evidence
            .verify_integrity(b"evidence-bytes")
            .expect("integrity should match");
    }

    #[test]
    fn rejects_tampered_content() {
        let evidence =
            EvidenceRecord::seal("ev-1", EvidenceClass::RawArtifact, sample_artifact(), None)
                .unwrap();
        let err = evidence
            .verify_integrity(b"tampered")
            .expect_err("tamper must fail");
        assert!(matches!(err, EvidenceError::IntegrityFailure { .. }));
    }

    #[test]
    fn records_access_audit_event() {
        let event = record_access(
            "ae-1",
            "ev-1",
            "analyst-1",
            AccessAction::ReadContent,
            true,
            Some("ticket-42".into()),
        );
        assert_eq!(event.outcome, "allowed");
        assert_eq!(event.action, AccessAction::ReadContent);
    }

    #[test]
    fn rejects_empty_evidence_id() {
        let err = EvidenceRecord::seal("", EvidenceClass::RawArtifact, sample_artifact(), None)
            .expect_err("empty id must fail");
        assert_eq!(err, EvidenceError::MissingId);
    }
}
