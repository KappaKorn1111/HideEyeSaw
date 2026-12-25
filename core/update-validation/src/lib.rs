//! SWUpdate package manifest validation and rollback requirement enforcement.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Update validation errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpdateValidationError {
    /// Required manifest field missing.
    #[error("missing manifest field: {0}")]
    MissingField(&'static str),
    /// Signature verification failed / unsigned package.
    #[error("signature validation failed: {0}")]
    Signature(String),
    /// Hash mismatch or invalid hash.
    #[error("hash validation failed: {0}")]
    Hash(String),
    /// Hardware compatibility check failed.
    #[error("hardware compatibility failed: {0}")]
    Hardware(String),
    /// Rollback requirement not satisfied.
    #[error("rollback requirement failed: {0}")]
    Rollback(String),
}

/// Hardware compatibility selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSelector {
    /// Board / product family.
    pub board: String,
    /// Compatible architecture (e.g. `armv7`, `aarch64`, `x86_64`).
    pub architecture: String,
    /// Optional minimum hardware revision.
    pub min_revision: Option<String>,
}

/// SWUpdate-oriented package manifest (validation contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwupdateManifest {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Lowercase hex SHA-256 of the update payload.
    pub payload_sha256: String,
    /// Detached or embedded signature present.
    pub signature_present: bool,
    /// Signature verification result from the trusted verifier.
    pub signature_valid: bool,
    /// Hardware compatibility constraints.
    pub hardware: HardwareSelector,
    /// Rollback slot / previous version reference required for install.
    pub rollback_reference: Option<String>,
    /// Whether a tested rollback procedure exists for this package.
    pub rollback_tested: bool,
}

/// Target device identity used during validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDevice {
    /// Board / product family.
    pub board: String,
    /// Architecture.
    pub architecture: String,
    /// Hardware revision.
    pub revision: String,
}

impl SwupdateManifest {
    /// Validate structural fields of the manifest.
    ///
    /// # Errors
    /// Returns [`UpdateValidationError`] when required fields are missing or malformed.
    pub fn validate_structure(&self) -> Result<(), UpdateValidationError> {
        if self.name.trim().is_empty() {
            return Err(UpdateValidationError::MissingField("name"));
        }
        if self.version.trim().is_empty() {
            return Err(UpdateValidationError::MissingField("version"));
        }
        if self.hardware.board.trim().is_empty() {
            return Err(UpdateValidationError::MissingField("hardware.board"));
        }
        if self.hardware.architecture.trim().is_empty() {
            return Err(UpdateValidationError::MissingField("hardware.architecture"));
        }
        let hash = self.payload_sha256.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(UpdateValidationError::Hash(
                "payload_sha256 must be 64 hex characters".into(),
            ));
        }
        Ok(())
    }

    /// Verify signature contract (signed + valid).
    ///
    /// # Errors
    /// Returns [`UpdateValidationError::Signature`] when unsigned or invalid.
    pub fn verify_signature_contract(&self) -> Result<(), UpdateValidationError> {
        if !self.signature_present {
            return Err(UpdateValidationError::Signature(
                "unsigned update packages are rejected".into(),
            ));
        }
        if !self.signature_valid {
            return Err(UpdateValidationError::Signature(
                "update signature is invalid".into(),
            ));
        }
        Ok(())
    }

    /// Verify payload bytes match the declared SHA-256.
    ///
    /// # Errors
    /// Returns [`UpdateValidationError::Hash`] on mismatch.
    pub fn verify_payload_hash(&self, payload: &[u8]) -> Result<(), UpdateValidationError> {
        let computed = hex::encode(Sha256::digest(payload));
        let declared = self.payload_sha256.trim().to_ascii_lowercase();
        if computed != declared {
            return Err(UpdateValidationError::Hash(format!(
                "declared {declared}, computed {computed}"
            )));
        }
        Ok(())
    }

    /// Verify hardware compatibility against a target device.
    ///
    /// # Errors
    /// Returns [`UpdateValidationError::Hardware`] when incompatible.
    pub fn verify_hardware(&self, target: &TargetDevice) -> Result<(), UpdateValidationError> {
        if self.hardware.board != target.board {
            return Err(UpdateValidationError::Hardware(format!(
                "board mismatch: package {}, target {}",
                self.hardware.board, target.board
            )));
        }
        if self.hardware.architecture != target.architecture {
            return Err(UpdateValidationError::Hardware(format!(
                "architecture mismatch: package {}, target {}",
                self.hardware.architecture, target.architecture
            )));
        }
        if let Some(min_revision) = &self.hardware.min_revision {
            if target.revision.as_str() < min_revision.as_str() {
                return Err(UpdateValidationError::Hardware(format!(
                    "revision {} is below required {min_revision}",
                    target.revision
                )));
            }
        }
        Ok(())
    }

    /// Enforce that a tested rollback reference exists before install.
    ///
    /// # Errors
    /// Returns [`UpdateValidationError::Rollback`] when rollback is not ready.
    pub fn enforce_rollback_requirement(&self) -> Result<(), UpdateValidationError> {
        match &self.rollback_reference {
            Some(reference) if !reference.trim().is_empty() => {}
            _ => {
                return Err(UpdateValidationError::Rollback(
                    "rollback_reference is required".into(),
                ));
            }
        }
        if !self.rollback_tested {
            return Err(UpdateValidationError::Rollback(
                "rollback procedure must be tested before install".into(),
            ));
        }
        Ok(())
    }

    /// Run the full validation contract for an install candidate.
    ///
    /// # Errors
    /// Returns the first [`UpdateValidationError`] encountered.
    pub fn validate_for_install(
        &self,
        payload: &[u8],
        target: &TargetDevice,
    ) -> Result<(), UpdateValidationError> {
        self.validate_structure()?;
        self.verify_signature_contract()?;
        self.verify_payload_hash(payload)?;
        self.verify_hardware(target)?;
        self.enforce_rollback_requirement()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(payload: &[u8]) -> SwupdateManifest {
        SwupdateManifest {
            name: "hideeyesaw-rootfs".into(),
            version: "1.0.0".into(),
            payload_sha256: hex::encode(Sha256::digest(payload)),
            signature_present: true,
            signature_valid: true,
            hardware: HardwareSelector {
                board: "hes-devkit".into(),
                architecture: "aarch64".into(),
                min_revision: Some("B".into()),
            },
            rollback_reference: Some("slot-a:0.9.0".into()),
            rollback_tested: true,
        }
    }

    fn sample_target() -> TargetDevice {
        TargetDevice {
            board: "hes-devkit".into(),
            architecture: "aarch64".into(),
            revision: "B".into(),
        }
    }

    #[test]
    fn accepts_valid_signed_package() {
        let payload = b"swupdate-payload";
        sample_manifest(payload)
            .validate_for_install(payload, &sample_target())
            .unwrap();
    }

    #[test]
    fn rejects_unsigned_package() {
        let payload = b"swupdate-payload";
        let mut manifest = sample_manifest(payload);
        manifest.signature_present = false;
        let err = manifest
            .validate_for_install(payload, &sample_target())
            .expect_err("unsigned must fail");
        assert!(matches!(err, UpdateValidationError::Signature(_)));
    }

    #[test]
    fn rejects_hash_mismatch() {
        let payload = b"swupdate-payload";
        let mut manifest = sample_manifest(payload);
        manifest.payload_sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000".into();
        let err = manifest
            .validate_for_install(payload, &sample_target())
            .expect_err("hash mismatch must fail");
        assert!(matches!(err, UpdateValidationError::Hash(_)));
    }

    #[test]
    fn rejects_incompatible_hardware() {
        let payload = b"swupdate-payload";
        let mut target = sample_target();
        target.board = "other-board".into();
        let err = sample_manifest(payload)
            .validate_for_install(payload, &target)
            .expect_err("hardware mismatch must fail");
        assert!(matches!(err, UpdateValidationError::Hardware(_)));
    }

    #[test]
    fn rejects_missing_rollback() {
        let payload = b"swupdate-payload";
        let mut manifest = sample_manifest(payload);
        manifest.rollback_reference = None;
        let err = manifest
            .validate_for_install(payload, &sample_target())
            .expect_err("rollback required");
        assert!(matches!(err, UpdateValidationError::Rollback(_)));
    }
}
