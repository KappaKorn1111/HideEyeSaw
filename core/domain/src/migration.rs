//! Schema migration harness (v1 identity migration).

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AuditEvent, AuditLog, AuditOutcome};
use crate::canonical::sha256_canonical;
use crate::common::SCHEMA_VERSION;
use crate::error::DomainError;
use crate::hash::Sha256Hex;

/// Result of an identity migration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MigrationResult {
    /// Migrated payload.
    pub migrated: Value,
    /// Audit event produced.
    pub audit: AuditEvent,
    /// Digest of the original payload.
    pub original_digest: Sha256Hex,
    /// Digest of the migrated payload.
    pub migrated_digest: Sha256Hex,
}

/// Identity migration for supported v1 payloads.
///
/// Preserves IDs and sealed evidence hashes. Never mutates `original`.
///
/// # Errors
/// Returns validation or serialization errors.
pub fn identity_migrate(
    original: &Value,
    audit: &AuditLog,
) -> Result<MigrationResult, DomainError> {
    if let Some(version) = original.get("schema_version").and_then(Value::as_str) {
        if version != SCHEMA_VERSION {
            return Err(DomainError::UnsupportedSchemaVersion(version.to_string()));
        }
    }
    let migrated = original.clone();
    if original.get("id") != migrated.get("id") {
        return Err(DomainError::Validation(
            "identity migration must preserve id".into(),
        ));
    }
    if original.get("sealed_record_hash") != migrated.get("sealed_record_hash") {
        return Err(DomainError::Validation(
            "identity migration must preserve sealed_record_hash".into(),
        ));
    }
    let original_digest = sha256_canonical(original)?;
    let migrated_digest = sha256_canonical(&migrated)?;
    let correlation = original
        .get("id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let event = AuditEvent {
        actor_id: "schema-migration-harness".into(),
        action: "schema.migrate.identity".into(),
        occurred_at: Utc::now(),
        outcome: AuditOutcome::Allowed,
        reason: Some("v1 identity migration".into()),
        job_id: None,
        correlation_id: correlation,
    };
    audit.record(event.clone());
    Ok(MigrationResult {
        migrated,
        audit: event,
        original_digest,
        migrated_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_id_and_sealed_hash() {
        let audit = AuditLog::new();
        let original = json!({
            "id": "018f1a2b-3c4d-7000-8000-000000000001",
            "schema_version": "1.0.0",
            "sealed_record_hash": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        });
        let before = original.clone();
        let result = identity_migrate(&original, &audit).unwrap();
        assert_eq!(original, before);
        assert_eq!(result.migrated["id"], original["id"]);
        assert_eq!(
            result.migrated["sealed_record_hash"],
            original["sealed_record_hash"]
        );
        assert_eq!(result.original_digest, result.migrated_digest);
        assert!(!audit.events().is_empty());
        assert_eq!(result.audit.action, "schema.migrate.identity");
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let audit = AuditLog::new();
        let original =
            json!({"id": "018f1a2b-3c4d-7000-8000-000000000001", "schema_version": "2.0.0"});
        assert!(identity_migrate(&original, &audit).is_err());
    }
}
