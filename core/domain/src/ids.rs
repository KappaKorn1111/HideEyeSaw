//! Entity identifiers (RFC 9562 UUIDs; UUIDv7 for new IDs).

use crate::error::DomainError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Stable entity identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId(Uuid);

impl EntityId {
    /// Generate a new UUIDv7 identifier.
    #[must_use]
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse and validate an RFC 9562 UUID string.
    ///
    /// Accepts lowercase hyphenated UUIDs with version nibble 1-8.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidId`] when the value is not a valid UUID.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        if !is_schema_uuid(value) {
            return Err(DomainError::InvalidId(value.to_string()));
        }
        Uuid::parse_str(value)
            .map(Self)
            .map_err(|err| DomainError::InvalidId(format!("{value}: {err}")))
    }

    /// Return the inner UUID.
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

fn is_schema_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, byte) in bytes.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            14 => {
                if !(b'1'..=b'8').contains(byte) {
                    return false;
                }
            }
            19 => {
                if !matches!(byte, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase() {
                    return false;
                }
            }
        }
    }
    true
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for EntityId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<Uuid> for EntityId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl Serialize for EntityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for EntityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_uuid_v7() {
        let id = EntityId::new_v7();
        let rendered = id.to_string();
        assert_eq!(rendered.len(), 36);
        assert_eq!(&rendered[14..15], "7");
        assert_eq!(EntityId::parse(&rendered).unwrap(), id);
    }

    #[test]
    fn rejects_display_name_ids() {
        assert!(EntityId::parse("artifact-demo").is_err());
        assert!(EntityId::parse("018F1A2B-3C4D-7000-8000-000000000001").is_err());
        assert!(EntityId::parse("018f1a2b-3c4d-0000-8000-000000000001").is_err());
    }

    #[test]
    fn serde_roundtrip() {
        let id = EntityId::parse("018f1a2b-3c4d-7000-8000-000000000001").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"018f1a2b-3c4d-7000-8000-000000000001\"");
        let parsed: EntityId = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, id);
    }
}
