//! Shared domain value types.

use crate::error::DomainError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Supported schema contract version.
pub const SCHEMA_VERSION: &str = "1.0.0";

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "private_key",
    "private-key",
    "access_key",
    "access-key",
];

/// Schema version wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaVersion(String);

impl SchemaVersion {
    /// Current supported version.
    #[must_use]
    pub fn v1() -> Self {
        Self(SCHEMA_VERSION.to_string())
    }

    /// Parse and reject unsupported versions.
    ///
    /// # Errors
    /// Returns [`DomainError::UnsupportedSchemaVersion`].
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        if value == SCHEMA_VERSION {
            Ok(Self(value.to_string()))
        } else {
            Err(DomainError::UnsupportedSchemaVersion(value.to_string()))
        }
    }

    /// Borrow the version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for SchemaVersion {
    fn default() -> Self {
        Self::v1()
    }
}

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Deterministic labels map.
pub type Labels = BTreeMap<String, String>;

/// Non-secret metadata object.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Metadata(Map<String, Value>);

impl Metadata {
    /// Empty metadata.
    #[must_use]
    pub fn empty() -> Self {
        Self(Map::new())
    }

    /// Construct metadata after rejecting secret keys.
    ///
    /// # Errors
    /// Returns [`DomainError::SecretInMetadata`] when a prohibited key is present.
    pub fn from_map(map: Map<String, Value>) -> Result<Self, DomainError> {
        let metadata = Self(map);
        metadata.validate()?;
        Ok(metadata)
    }

    /// Validate that metadata does not contain secret keys.
    ///
    /// # Errors
    /// Returns [`DomainError::SecretInMetadata`] when a prohibited key is present.
    pub fn validate(&self) -> Result<(), DomainError> {
        reject_secret_keys(&self.0)
    }

    /// Borrow the underlying map.
    #[must_use]
    pub const fn as_map(&self) -> &Map<String, Value> {
        &self.0
    }
}

fn reject_secret_keys(map: &Map<String, Value>) -> Result<(), DomainError> {
    for (key, value) in map {
        let lower = key.to_ascii_lowercase();
        if SECRET_KEYS.contains(&lower.as_str()) {
            return Err(DomainError::SecretInMetadata(key.clone()));
        }
        if let Value::Object(nested) = value {
            reject_secret_keys(nested)?;
        }
    }
    Ok(())
}

impl Serialize for Metadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        Self::from_map(map).map_err(serde::de::Error::custom)
    }
}

/// Confidence in range 0.0..=1.0.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Confidence(f64);

impl Confidence {
    /// Construct a validated confidence value.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidConfidence`] when out of range.
    pub fn new(value: f64) -> Result<Self, DomainError> {
        if !(0.0..=1.0).contains(&value) || value.is_nan() {
            return Err(DomainError::InvalidConfidence(value.to_string()));
        }
        Ok(Self(value))
    }

    /// Inner value.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Serialize for Confidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Provenance describing how a record was obtained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Source description.
    pub source: String,
    /// Extraction or collection method.
    pub method: String,
    /// When provenance was recorded.
    pub recorded_at: DateTime<Utc>,
    /// Optional actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    /// Optional notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Resource limits for jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Timeout seconds.
    pub timeout_seconds: u32,
    /// Memory ceiling in MiB.
    pub max_memory_mb: u32,
    /// Optional CPU percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_percent: Option<u8>,
    /// Optional disk ceiling in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_mb: Option<u32>,
}

/// Structured error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorObject {
    /// Stable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Map<String, Value>>,
    /// Whether retry is appropriate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

/// Severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Informational,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// Priority levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// Common envelope fields present on every entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityEnvelope {
    /// Stable ID.
    pub id: crate::ids::EntityId,
    /// Entity type discriminator.
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state name.
    pub lifecycle_state: String,
    /// Labels.
    pub labels: Labels,
    /// Metadata.
    pub metadata: Metadata,
}

/// Ensure UTC timestamps are present (`DateTime<Utc>` already normalizes).
#[must_use]
pub fn require_utc(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_version_rejects_other() {
        assert!(SchemaVersion::parse("1.0.0").is_ok());
        assert!(SchemaVersion::parse("2.0.0").is_err());
    }

    #[test]
    fn metadata_rejects_secret_keys() {
        let mut map = Map::new();
        map.insert("password".into(), json!("nope"));
        assert!(Metadata::from_map(map).is_err());
        let mut nested = Map::new();
        nested.insert("nested".into(), json!({"api_key": "x"}));
        assert!(Metadata::from_map(nested).is_err());
        let mut ok = Map::new();
        ok.insert("synthetic".into(), json!(true));
        assert!(Metadata::from_map(ok).is_ok());
    }

    #[test]
    fn confidence_bounds() {
        assert!(Confidence::new(0.0).is_ok());
        assert!(Confidence::new(1.0).is_ok());
        assert!(Confidence::new(-0.01).is_err());
        assert!(Confidence::new(1.01).is_err());
        assert!(Confidence::new(f64::NAN).is_err());
    }
}
