//! Canonical JSON serialization for deterministic hashing.

use crate::error::DomainError;
use crate::hash::Sha256Hex;
use serde::Serialize;
use serde_json::Value;

/// Recursively sort object keys for deterministic JSON.
#[must_use]
pub fn sort_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut out = serde_json::Map::new();
            for (key, nested) in entries {
                out.insert(key, sort_value(nested));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_value).collect()),
        other => other,
    }
}

/// Serialize `value` to canonical UTF-8 JSON (sorted keys, compact).
///
/// # Errors
/// Returns [`DomainError::Serialization`] on serde failures.
pub fn canonicalize<T: Serialize>(value: &T) -> Result<String, DomainError> {
    let raw =
        serde_json::to_value(value).map_err(|err| DomainError::Serialization(err.to_string()))?;
    let sorted = sort_value(raw);
    serde_json::to_string(&sorted).map_err(|err| DomainError::Serialization(err.to_string()))
}

/// SHA-256 of canonical JSON.
///
/// # Errors
/// Returns serialization errors from [`canonicalize`].
pub fn sha256_canonical<T: Serialize>(value: &T) -> Result<Sha256Hex, DomainError> {
    Ok(Sha256Hex::hash_str(&canonicalize(value)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_is_stable() {
        let left = canonicalize(&json!({"b":1,"a":{"d":2,"c":3}})).unwrap();
        let right = canonicalize(&json!({"a":{"c":3,"d":2},"b":1})).unwrap();
        assert_eq!(left, right);
        assert_eq!(left, r#"{"a":{"c":3,"d":2},"b":1}"#);
        assert_eq!(
            sha256_canonical(&json!({"a":1,"b":2})).unwrap(),
            sha256_canonical(&json!({"b":2,"a":1})).unwrap()
        );
    }
}
