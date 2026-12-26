//! Append-only chain-of-custody events and validation.

use crate::error::VaultError;
use crate::types::{ActorType, ChainEventType, ChainOfCustodyEvent};
use chrono::{DateTime, Utc};
use hideeyesaw_domain::{sha256_canonical, EntityId, Metadata, Sha256Hex, SCHEMA_VERSION};
use serde::Serialize;
use serde_json::{json, Value};

/// Build a chain event with deterministic event_hash linking to previous_event_hash.
///
/// # Errors
/// Returns serialization errors.
pub fn build_chain_event(
    event_type: ChainEventType,
    artifact_id: Option<EntityId>,
    evidence_id: Option<EntityId>,
    actor_type: ActorType,
    actor_id: impl Into<String>,
    action_timestamp: DateTime<Utc>,
    reason: impl Into<String>,
    source_reference: Option<String>,
    destination_reference: Option<String>,
    previous_event_hash: Option<Sha256Hex>,
    metadata: Metadata,
    clock_uncertainty: Option<String>,
) -> Result<ChainOfCustodyEvent, VaultError> {
    let event_id = EntityId::new_v7();
    let actor_id = actor_id.into();
    let reason = reason.into();
    // Hash payload excludes event_hash itself.
    let preimage = json!({
        "event_id": event_id.to_string(),
        "event_type": event_type.as_str(),
        "artifact_id": artifact_id.map(|id| id.to_string()),
        "evidence_id": evidence_id.map(|id| id.to_string()),
        "actor_type": actor_type.as_str(),
        "actor_id": actor_id,
        "action_timestamp": action_timestamp,
        "clock_uncertainty": clock_uncertainty,
        "reason": reason,
        "source_reference": source_reference,
        "destination_reference": destination_reference,
        "previous_event_hash": previous_event_hash.as_ref().map(Sha256Hex::as_str),
        "metadata": metadata.as_map(),
        "schema_version": SCHEMA_VERSION,
    });
    let event_hash = sha256_canonical(&preimage)?;
    Ok(ChainOfCustodyEvent {
        event_id,
        event_type,
        artifact_id,
        evidence_id,
        actor_type,
        actor_id,
        action_timestamp,
        clock_uncertainty,
        reason,
        source_reference,
        destination_reference,
        previous_event_hash,
        event_hash,
        metadata,
        schema_version: SCHEMA_VERSION.to_string(),
    })
}

/// Result of validating a chain.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChainValidationReport {
    /// Whether the chain is intact.
    pub valid: bool,
    /// Subject artifact or evidence id.
    pub subject_id: String,
    /// Number of events examined.
    pub event_count: usize,
    /// Break description when invalid.
    pub break_description: Option<String>,
    /// Index of first break when found.
    pub break_index: Option<usize>,
    /// Integrity status label.
    pub integrity_status: String,
}

/// Validate an ordered chain (oldest first).
///
/// Does not rewrite a broken chain — reports and leaves quarantine to the caller.
#[must_use]
pub fn validate_chain(events: &[ChainOfCustodyEvent]) -> ChainValidationReport {
    if events.is_empty() {
        return ChainValidationReport {
            valid: true,
            subject_id: String::new(),
            event_count: 0,
            break_description: None,
            break_index: None,
            integrity_status: "empty".into(),
        };
    }
    let subject_id = events[0]
        .artifact_id
        .or(events[0].evidence_id)
        .map(|id| id.to_string())
        .unwrap_or_default();

    let mut seen_hashes = std::collections::HashSet::new();
    let mut previous: Option<&Sha256Hex> = None;
    for (idx, event) in events.iter().enumerate() {
        if !seen_hashes.insert(event.event_hash.as_str().to_string()) {
            return ChainValidationReport {
                valid: false,
                subject_id,
                event_count: events.len(),
                break_description: Some(format!("duplicated event_hash at index {idx}")),
                break_index: Some(idx),
                integrity_status: "broken".into(),
            };
        }
        // Recompute hash.
        let preimage = json!({
            "event_id": event.event_id.to_string(),
            "event_type": event.event_type.as_str(),
            "artifact_id": event.artifact_id.map(|id| id.to_string()),
            "evidence_id": event.evidence_id.map(|id| id.to_string()),
            "actor_type": event.actor_type.as_str(),
            "actor_id": event.actor_id,
            "action_timestamp": event.action_timestamp,
            "clock_uncertainty": event.clock_uncertainty,
            "reason": event.reason,
            "source_reference": event.source_reference,
            "destination_reference": event.destination_reference,
            "previous_event_hash": event.previous_event_hash.as_ref().map(Sha256Hex::as_str),
            "metadata": event.metadata.as_map(),
            "schema_version": event.schema_version,
        });
        let expected = match sha256_canonical(&preimage) {
            Ok(digest) => digest,
            Err(_) => {
                return ChainValidationReport {
                    valid: false,
                    subject_id,
                    event_count: events.len(),
                    break_description: Some(format!("event hash serialization failure at {idx}")),
                    break_index: Some(idx),
                    integrity_status: "broken".into(),
                };
            }
        };
        if expected != event.event_hash {
            return ChainValidationReport {
                valid: false,
                subject_id,
                event_count: events.len(),
                break_description: Some(format!("altered event_hash at index {idx}")),
                break_index: Some(idx),
                integrity_status: "broken".into(),
            };
        }
        match (previous, event.previous_event_hash.as_ref()) {
            (None, None) => {}
            (None, Some(_)) if idx == 0 => {}
            (Some(prev), Some(link)) if prev == link => {}
            (Some(_), None) => {
                return ChainValidationReport {
                    valid: false,
                    subject_id,
                    event_count: events.len(),
                    break_description: Some(format!("missing previous_event_hash at index {idx}")),
                    break_index: Some(idx),
                    integrity_status: "broken".into(),
                };
            }
            _ => {
                return ChainValidationReport {
                    valid: false,
                    subject_id,
                    event_count: events.len(),
                    break_description: Some(format!(
                        "chain link mismatch or reordered event at index {idx}"
                    )),
                    break_index: Some(idx),
                    integrity_status: "broken".into(),
                };
            }
        }
        previous = Some(&event.event_hash);
    }
    ChainValidationReport {
        valid: true,
        subject_id,
        event_count: events.len(),
        break_description: None,
        break_index: None,
        integrity_status: "intact".into(),
    }
}

/// Identify the first break, if any.
#[must_use]
pub fn identify_break(events: &[ChainOfCustodyEvent]) -> Option<(usize, String)> {
    let report = validate_chain(events);
    report.break_index.zip(report.break_description)
}

/// Export a chain report as JSON value.
#[must_use]
pub fn export_chain_report(events: &[ChainOfCustodyEvent]) -> Value {
    let report = validate_chain(events);
    json!({
        "validation": report,
        "events": events,
    })
}

/// Rebuild a read-only index of event_id → event_hash (never rewrites the chain).
#[must_use]
pub fn rebuild_read_only_index(events: &[ChainOfCustodyEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .map(|event| {
            (
                event.event_id.to_string(),
                event.event_hash.as_str().to_string(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hideeyesaw_domain::Metadata;

    #[test]
    fn links_and_detects_tamper() {
        let e1 = build_chain_event(
            ChainEventType::Created,
            Some(EntityId::new_v7()),
            None,
            ActorType::System,
            "vault",
            Utc::now(),
            "create",
            None,
            None,
            None,
            Metadata::empty(),
            None,
        )
        .unwrap();
        let e2 = build_chain_event(
            ChainEventType::Stored,
            e1.artifact_id,
            None,
            ActorType::System,
            "vault",
            Utc::now(),
            "store",
            None,
            None,
            Some(e1.event_hash.clone()),
            Metadata::empty(),
            None,
        )
        .unwrap();
        assert!(validate_chain(&[e1.clone(), e2.clone()]).valid);
        let mut bad = e2.clone();
        bad.reason = "tampered".into();
        assert!(!validate_chain(&[e1, bad]).valid);
    }
}
