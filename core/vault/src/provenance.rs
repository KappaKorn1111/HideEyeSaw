//! Provenance validation and secret redaction for source references.

use crate::error::VaultError;
use crate::types::{TimestampQuality, ValueOrigin, VaultProvenance};
use chrono::{DateTime, Utc};
use hideeyesaw_domain::{ArtifactSourceType, EntityId, Provenance};

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "auth_token",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "client_secret",
];

/// Redact credentials and secret query parameters from a source reference.
#[must_use]
pub fn redact_source_reference(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if let Some(idx) = lower.find("bearer ") {
        let after = idx + "bearer ".len();
        let rest = &input[after..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '&' || c == '#' || c == '"')
            .unwrap_or(rest.len());
        let mut out = String::new();
        out.push_str(&input[..idx]);
        out.push_str("bearer [REDACTED]");
        out.push_str(&redact_query_and_pairs(&rest[end..]));
        return out;
    }
    redact_query_and_pairs(input)
}

fn redact_query_and_pairs(input: &str) -> String {
    // Split into base + query when '?' present.
    if let Some((base, query)) = input.split_once('?') {
        let redacted_query = query
            .split('&')
            .map(redact_kv)
            .collect::<Vec<_>>()
            .join("&");
        return format!("{base}?{redacted_query}");
    }
    // Also handle ampersand-joined pairs without '?'.
    if input.contains('&') && input.contains('=') {
        return input
            .split('&')
            .map(redact_kv)
            .collect::<Vec<_>>()
            .join("&");
    }
    redact_kv(input)
}

fn redact_kv(pair: &str) -> String {
    if let Some((key, _value)) = pair.split_once('=') {
        let key_l = key.to_ascii_lowercase();
        if SECRET_KEYS.iter().any(|s| key_l == *s) {
            return format!("{key}=[REDACTED]");
        }
    }
    pair.to_string()
}

/// Validate vault provenance completeness (Fortress: never invent missing values).
///
/// # Errors
/// Returns [`VaultError::IntegrityRejected`] when required fields are missing/blank.
pub fn validate_vault_provenance(prov: &VaultProvenance) -> Result<(), VaultError> {
    for (name, value) in [
        ("source_type", prov.source_type.as_str()),
        ("source_reference", prov.source_reference.as_str()),
        ("collection_method", prov.collection_method.as_str()),
        ("collected_by", prov.collected_by.as_str()),
        ("authorization_scope", prov.authorization_scope.as_str()),
        ("acquisition_tool", prov.acquisition_tool.as_str()),
        (
            "acquisition_tool_version",
            prov.acquisition_tool_version.as_str(),
        ),
        (
            "acquisition_host_reference",
            prov.acquisition_host_reference.as_str(),
        ),
    ] {
        if value.trim().is_empty() {
            return Err(VaultError::IntegrityRejected(format!(
                "missing provenance field {name}"
            )));
        }
    }
    if prov.source_reference != redact_source_reference(&prov.source_reference) {
        return Err(VaultError::IntegrityRejected(
            "source_reference contains unredacted secrets".into(),
        ));
    }
    Ok(())
}

/// Build vault provenance from ingest inputs, marking unavailable fields as unknown.
///
/// # Errors
/// Returns validation errors for blank required caller-supplied fields.
#[allow(clippy::too_many_arguments)]
pub fn build_vault_provenance(
    source_type: ArtifactSourceType,
    source_reference: &str,
    collection_method: &str,
    collected_by: &str,
    authorization_scope: &str,
    acquisition_tool: &str,
    acquisition_tool_version: &str,
    acquisition_host_reference: &str,
    acquired_at: Option<DateTime<Utc>>,
    acquired_at_quality: TimestampQuality,
    field_origin: ValueOrigin,
    imported_at: DateTime<Utc>,
    parent_artifact_id: Option<EntityId>,
    notes: Option<String>,
) -> Result<VaultProvenance, VaultError> {
    let source_reference = redact_source_reference(source_reference);
    if source_reference.trim().is_empty() {
        return Err(VaultError::IntegrityRejected(
            "missing source_reference".into(),
        ));
    }
    let (acquired_at, acquired_at_quality) = match acquired_at {
        Some(ts) => (ts, acquired_at_quality),
        None => (imported_at, TimestampQuality::Unknown),
    };
    let prov = VaultProvenance {
        source_type: source_type.as_str().to_string(),
        source_reference,
        collection_method: non_empty_or_unknown(collection_method),
        collected_by: non_empty_or_unknown(collected_by),
        authorization_scope: non_empty_or_unknown(authorization_scope),
        acquisition_tool: non_empty_or_unknown(acquisition_tool),
        acquisition_tool_version: non_empty_or_unknown(acquisition_tool_version),
        acquisition_host_reference: non_empty_or_unknown(acquisition_host_reference),
        acquired_at,
        imported_at,
        acquired_at_quality,
        field_origin,
        parent_artifact_id,
        transformation_history: Vec::new(),
        notes,
    };
    validate_vault_provenance(&prov)?;
    Ok(prov)
}

fn non_empty_or_unknown(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        "unknown".into()
    } else {
        trimmed.to_string()
    }
}

/// Map vault provenance into the domain `Provenance` envelope for Artifact entities.
#[must_use]
pub fn to_domain_provenance(prov: &VaultProvenance) -> Provenance {
    Provenance {
        source: prov.source_reference.clone(),
        method: prov.collection_method.clone(),
        recorded_at: prov.imported_at,
        actor_id: Some(prov.collected_by.clone()),
        notes: prov.notes.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_passwords() {
        let raw = "https://example.test/path?token=abc123&password=hunter2&ok=1";
        let redacted = redact_source_reference(raw);
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("hunter2"));
        assert!(redacted.contains("ok=1"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_bearer() {
        let raw = "Authorization bearer SUPERSECRET value";
        let redacted = redact_source_reference(raw);
        assert!(!redacted.contains("SUPERSECRET"));
        assert!(redacted.contains("[REDACTED]"));
    }
}
