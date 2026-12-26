//! Legacy Prompt 02 intake API preserved for `hideeyesaw-evidence` compatibility.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::IntakeError;
use crate::hash::{is_valid_sha256_hex, sha256_hex};

/// Provenance describing how an artifact entered the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Human or system that submitted the artifact.
    pub collector_id: String,
    /// Authorized case or engagement identifier.
    pub case_id: String,
    /// Origin description (host path, device id, transfer ticket, etc.).
    pub origin: String,
    /// Collection method label (manual upload, forensic image, device dump).
    pub method: String,
    /// UTC timestamp when collection occurred.
    pub collected_at: DateTime<Utc>,
}

impl Provenance {
    /// Validate that provenance fields are present and non-empty.
    ///
    /// # Errors
    /// Returns [`IntakeError::MissingField`] or [`IntakeError::Malformed`] when invalid.
    pub fn validate(&self) -> Result<(), IntakeError> {
        for (name, value) in [
            ("collector_id", self.collector_id.as_str()),
            ("case_id", self.case_id.as_str()),
            ("origin", self.origin.as_str()),
            ("method", self.method.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(IntakeError::MissingField(name));
            }
        }
        if self.method.contains('\0') || self.origin.contains('\0') {
            return Err(IntakeError::Malformed(
                "null bytes are not allowed in provenance strings".into(),
            ));
        }
        Ok(())
    }
}

/// Immutable artifact accepted by intake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Stable artifact identifier.
    pub artifact_id: String,
    /// Lowercase hex SHA-256 of content.
    pub sha256: String,
    /// Content length in bytes.
    pub size_bytes: u64,
    /// Optional media type / MIME label.
    pub content_type: Option<String>,
    /// Provenance metadata.
    pub provenance: Provenance,
    /// UTC timestamp of intake acceptance.
    pub ingested_at: DateTime<Utc>,
}

/// Validate and accept artifact bytes with provenance.
///
/// If `declared_sha256` is provided it must match the computed digest.
///
/// # Errors
/// Returns [`IntakeError`] when inputs are missing, malformed, or hashes disagree.
pub fn intake_artifact(
    artifact_id: impl Into<String>,
    bytes: &[u8],
    provenance: Provenance,
    declared_sha256: Option<&str>,
    content_type: Option<String>,
) -> Result<ArtifactRecord, IntakeError> {
    let artifact_id = artifact_id.into();
    if artifact_id.trim().is_empty() {
        return Err(IntakeError::MissingField("artifact_id"));
    }
    if bytes.is_empty() {
        return Err(IntakeError::Malformed(
            "artifact bytes must not be empty".into(),
        ));
    }
    provenance.validate()?;

    let computed = sha256_hex(bytes);
    if let Some(declared) = declared_sha256 {
        let normalized = declared.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(IntakeError::MissingField("declared_sha256"));
        }
        if !is_valid_sha256_hex(&normalized) {
            return Err(IntakeError::Malformed(
                "declared_sha256 must be 64 hex characters".into(),
            ));
        }
        if normalized != computed {
            return Err(IntakeError::HashMismatch {
                declared: normalized,
                computed,
            });
        }
    }

    Ok(ArtifactRecord {
        artifact_id,
        sha256: computed,
        size_bytes: bytes.len() as u64,
        content_type,
        provenance,
        ingested_at: Utc::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_provenance() -> Provenance {
        Provenance {
            collector_id: "analyst-1".into(),
            case_id: "CASE-001".into(),
            origin: "lab-transfer/ticket-9".into(),
            method: "manual-upload".into(),
            collected_at: Utc::now(),
        }
    }

    #[test]
    fn hashes_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn intake_accepts_valid_artifact() {
        let record = intake_artifact(
            "art-1",
            b"payload",
            sample_provenance(),
            None,
            Some("application/octet-stream".into()),
        )
        .expect("intake should succeed");
        assert_eq!(record.artifact_id, "art-1");
        assert_eq!(record.size_bytes, 7);
        assert_eq!(record.sha256, sha256_hex(b"payload"));
    }

    #[test]
    fn intake_rejects_empty_bytes() {
        let err = intake_artifact("art-1", b"", sample_provenance(), None, None)
            .expect_err("empty bytes must fail");
        assert!(matches!(err, IntakeError::Malformed(_)));
    }

    #[test]
    fn intake_rejects_missing_provenance() {
        let mut provenance = sample_provenance();
        provenance.case_id.clear();
        let err = intake_artifact("art-1", b"x", provenance, None, None)
            .expect_err("missing case_id must fail");
        assert_eq!(err, IntakeError::MissingField("case_id"));
    }

    #[test]
    fn intake_rejects_hash_mismatch() {
        let err = intake_artifact(
            "art-1",
            b"payload",
            sample_provenance(),
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            None,
        )
        .expect_err("hash mismatch must fail");
        assert!(matches!(err, IntakeError::HashMismatch { .. }));
    }

    #[test]
    fn intake_rejects_malformed_declared_hash() {
        let err = intake_artifact(
            "art-1",
            b"payload",
            sample_provenance(),
            Some("not-a-hash"),
            None,
        )
        .expect_err("malformed hash must fail");
        assert!(matches!(err, IntakeError::Malformed(_)));
    }
}
