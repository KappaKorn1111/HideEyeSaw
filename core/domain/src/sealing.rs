//! Evidence sealing and correction helpers.

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::audit::{AuditEvent, AuditLog, AuditOutcome};
use crate::canonical::sha256_canonical;
use crate::common::{Confidence, Labels, Metadata, Provenance, SchemaVersion};
use crate::entities::{
    Evidence, EvidenceLifecycle, EvidenceLocation, EvidenceType, Observation, RedactionStatus,
};
use crate::error::DomainError;
use crate::hash::Sha256Hex;
use crate::ids::EntityId;
use crate::lifecycle::assert_evidence_transition;

/// Canonical payload hashed at seal time. `sealed_record_hash` is omitted so the digest is not circular.
#[derive(Serialize)]
struct SealPayload<'a> {
    id: EntityId,
    entity_type: &'a str,
    schema_version: &'a SchemaVersion,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    lifecycle_state: EvidenceLifecycle,
    labels: &'a Labels,
    metadata: &'a Metadata,
    artifact_id: EntityId,
    evidence_type: EvidenceType,
    location: &'a EvidenceLocation,
    observed_at: DateTime<Utc>,
    observation: &'a Observation,
    provenance: &'a Provenance,
    confidence: Confidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_id: Option<EntityId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related_entity_ids: Option<&'a Vec<EntityId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_record_id: Option<&'a String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_digest: Option<&'a Sha256Hex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction_status: Option<RedactionStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supersedes_id: Option<EntityId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    correction_reason: Option<&'a String>,
    sealed_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_seal_hash: Option<&'a Sha256Hex>,
}

fn record_audit(
    audit: &AuditLog,
    actor_id: &str,
    action: &str,
    occurred_at: DateTime<Utc>,
    outcome: AuditOutcome,
    reason: Option<String>,
) {
    audit.record(AuditEvent {
        actor_id: actor_id.to_string(),
        action: action.to_string(),
        occurred_at,
        outcome,
        reason,
        job_id: None,
        correlation_id: None,
    });
}

/// Seal evidence: canonicalize, hash, set sealed fields, transition to sealed.
///
/// # Errors
/// Returns domain errors for illegal transitions or serialization failures.
pub fn seal_evidence(
    mut evidence: Evidence,
    actor_id: &str,
    audit: &AuditLog,
    sealed_at: DateTime<Utc>,
) -> Result<Evidence, DomainError> {
    if evidence.lifecycle_state == EvidenceLifecycle::Sealed {
        record_audit(
            audit,
            actor_id,
            "evidence.seal",
            Utc::now(),
            AuditOutcome::Denied,
            Some("already sealed".into()),
        );
        return Err(DomainError::SealedImmutable("already sealed".into()));
    }
    assert_evidence_transition(evidence.lifecycle_state.as_str(), "sealed")?;
    evidence.metadata.validate()?;
    let previous = evidence.sealed_record_hash.clone();
    let payload = SealPayload {
        id: evidence.id,
        entity_type: &evidence.entity_type,
        schema_version: &evidence.schema_version,
        created_at: evidence.created_at,
        updated_at: sealed_at,
        lifecycle_state: EvidenceLifecycle::Sealed,
        labels: &evidence.labels,
        metadata: &evidence.metadata,
        artifact_id: evidence.artifact_id,
        evidence_type: evidence.evidence_type,
        location: &evidence.location,
        observed_at: evidence.observed_at,
        observation: &evidence.observation,
        provenance: &evidence.provenance,
        confidence: evidence.confidence,
        case_id: evidence.case_id,
        related_entity_ids: evidence.related_entity_ids.as_ref(),
        source_record_id: evidence.source_record_id.as_ref(),
        content_digest: evidence.content_digest.as_ref(),
        redaction_status: evidence.redaction_status,
        supersedes_id: evidence.supersedes_id,
        correction_reason: evidence.correction_reason.as_ref(),
        sealed_at,
        previous_seal_hash: previous.as_ref(),
    };
    let digest = sha256_canonical(&payload)?;
    evidence.lifecycle_state = EvidenceLifecycle::Sealed;
    evidence.updated_at = sealed_at;
    evidence.sealed_at = Some(sealed_at);
    evidence.sealed_record_hash = Some(digest);
    evidence.previous_seal_hash = previous;
    record_audit(
        audit,
        actor_id,
        "evidence.seal",
        sealed_at,
        AuditOutcome::Allowed,
        None,
    );
    Ok(evidence)
}

/// Reject mutation or deletion of sealed evidence and audit the attempt.
///
/// # Errors
/// Returns [`DomainError::SealedImmutable`] when the record is sealed.
pub fn assert_sealed_immutable(
    evidence: &Evidence,
    action: &str,
    actor_id: &str,
    audit: &AuditLog,
) -> Result<(), DomainError> {
    if evidence.lifecycle_state != EvidenceLifecycle::Sealed {
        return Ok(());
    }
    record_audit(
        audit,
        actor_id,
        &format!("evidence.{action}"),
        Utc::now(),
        AuditOutcome::Denied,
        Some("sealed evidence is immutable".into()),
    );
    Err(DomainError::SealedImmutable(format!(
        "cannot {action} sealed evidence {}",
        evidence.id
    )))
}

/// Build a correction record referencing `supersedes_id` without mutating the original.
///
/// # Errors
/// Returns errors when the original is not sealed or inputs are invalid.
pub fn build_correction(
    original: &Evidence,
    new_id: EntityId,
    correction_reason: impl Into<String>,
    observation: Observation,
    actor_id: &str,
    audit: &AuditLog,
) -> Result<Evidence, DomainError> {
    if original.lifecycle_state != EvidenceLifecycle::Sealed {
        return Err(DomainError::Validation(
            "corrections require a sealed original record".into(),
        ));
    }
    let reason = correction_reason.into();
    if reason.trim().is_empty() {
        return Err(DomainError::Validation(
            "correction_reason must be non-empty".into(),
        ));
    }
    let now = Utc::now();
    let mut correction = original.clone();
    correction.id = new_id;
    correction.lifecycle_state = EvidenceLifecycle::Observed;
    correction.created_at = now;
    correction.updated_at = now;
    correction.observation = observation;
    correction.supersedes_id = Some(original.id);
    correction.correction_reason = Some(reason.clone());
    correction.sealed_at = None;
    correction.sealed_record_hash = None;
    correction
        .previous_seal_hash
        .clone_from(&original.sealed_record_hash);
    correction.provenance.method = "correction".into();
    correction.provenance.recorded_at = now;
    correction.provenance.actor_id = Some(actor_id.to_string());
    correction.provenance.notes = Some(reason.clone());
    record_audit(
        audit,
        actor_id,
        "evidence.correct",
        now,
        AuditOutcome::Allowed,
        Some(format!("supersedes {}", original.id)),
    );
    Ok(correction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{Confidence, Metadata, Provenance, SchemaVersion};
    use crate::entities::{EvidenceLocation, EvidenceType, LocationKind, EVIDENCE_TYPE};
    use chrono::TimeZone;
    use std::collections::BTreeMap;

    fn sample(state: EvidenceLifecycle) -> Evidence {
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
    fn seal_sets_hash_and_rejects_reseal() {
        let audit = AuditLog::new();
        let sealed_at = Utc.with_ymd_and_hms(2024, 6, 1, 12, 5, 0).unwrap();
        let sealed = seal_evidence(
            sample(EvidenceLifecycle::Reviewed),
            "analyst-1",
            &audit,
            sealed_at,
        )
        .unwrap();
        assert_eq!(sealed.lifecycle_state, EvidenceLifecycle::Sealed);
        assert!(sealed.sealed_record_hash.is_some());
        assert!(seal_evidence(sealed.clone(), "analyst-1", &audit, sealed_at).is_err());
        assert!(assert_sealed_immutable(&sealed, "mutate", "analyst-1", &audit).is_err());
        assert!(audit.events().iter().any(
            |event| event.action == "evidence.mutate" && event.outcome == AuditOutcome::Denied
        ));
    }

    #[test]
    fn correction_preserves_original_hash() {
        let audit = AuditLog::new();
        let sealed_at = Utc.with_ymd_and_hms(2024, 6, 1, 12, 5, 0).unwrap();
        let sealed = seal_evidence(
            sample(EvidenceLifecycle::Reviewed),
            "analyst-1",
            &audit,
            sealed_at,
        )
        .unwrap();
        let original_hash = sealed.sealed_record_hash.clone();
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
        assert_eq!(sealed.sealed_record_hash, original_hash);
        assert_eq!(correction.lifecycle_state, EvidenceLifecycle::Observed);
        assert!(correction.sealed_record_hash.is_none());
    }
}
