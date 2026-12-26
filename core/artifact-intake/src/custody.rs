//! Chain-of-custody style event recording for intake (separate from vault CAS).

use crate::error::IntakeError;
use crate::hash::sha256_hex;
use chrono::Utc;
use hideeyesaw_domain::SCHEMA_VERSION;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Append-only intake chain-of-custody log rooted under quarantine/audit.
#[derive(Debug, Clone)]
pub struct IntakeCustodyLog {
    root: PathBuf,
    previous_hash: Option<String>,
}

impl IntakeCustodyLog {
    /// Open (or create) the custody directory under `quarantine_root/audit/custody`.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(quarantine_root: impl Into<PathBuf>) -> Result<Self, IntakeError> {
        let root = quarantine_root.into().join("audit").join("custody");
        fs::create_dir_all(&root)
            .map_err(|err| IntakeError::Persistence(format!("custody mkdir: {err}")))?;
        Ok(Self {
            root,
            previous_hash: None,
        })
    }

    /// Record a custody event and return its event id / hash reference.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn record(
        &mut self,
        event_type: &str,
        intake_request_id: &str,
        actor_id: &str,
        reason: &str,
        source_reference: Option<&str>,
        destination_reference: Option<&str>,
        metadata: Map<String, Value>,
    ) -> Result<String, IntakeError> {
        let event_id = uuid::Uuid::now_v7().to_string();
        let action_timestamp = Utc::now().to_rfc3339();
        let mut preimage = Map::new();
        preimage.insert(
            "schema_version".into(),
            Value::String(SCHEMA_VERSION.into()),
        );
        preimage.insert("event_id".into(), Value::String(event_id.clone()));
        preimage.insert("event_type".into(), Value::String(event_type.into()));
        preimage.insert(
            "intake_request_id".into(),
            Value::String(intake_request_id.into()),
        );
        preimage.insert("actor_type".into(), Value::String("service".into()));
        preimage.insert("actor_id".into(), Value::String(actor_id.into()));
        preimage.insert(
            "action_timestamp".into(),
            Value::String(action_timestamp.clone()),
        );
        preimage.insert("reason".into(), Value::String(reason.into()));
        if let Some(src) = source_reference {
            preimage.insert("source_reference".into(), Value::String(src.into()));
        }
        if let Some(dst) = destination_reference {
            preimage.insert("destination_reference".into(), Value::String(dst.into()));
        }
        if let Some(prev) = &self.previous_hash {
            preimage.insert("previous_event_hash".into(), Value::String(prev.clone()));
        }
        preimage.insert("metadata".into(), Value::Object(metadata));

        let canonical = hideeyesaw_domain::canonicalize(&hideeyesaw_domain::sort_value(
            Value::Object(preimage.clone()),
        ))
        .map_err(|err| IntakeError::Persistence(format!("custody canonicalize: {err}")))?;
        let event_hash = sha256_hex(canonical.as_bytes());
        preimage.insert("event_hash".into(), Value::String(event_hash.clone()));

        let path = self.root.join(format!("{event_id}.json"));
        if path.exists() {
            return Err(IntakeError::Persistence(
                "custody event object already exists (no overwrite)".into(),
            ));
        }
        let text = hideeyesaw_domain::canonicalize(&hideeyesaw_domain::sort_value(Value::Object(
            preimage,
        )))
        .map_err(|err| IntakeError::Persistence(format!("custody write canonicalize: {err}")))?;
        fs::write(&path, text)
            .map_err(|err| IntakeError::Persistence(format!("custody write: {err}")))?;
        self.previous_hash = Some(event_hash);
        Ok(format!("custody://intake/{event_id}"))
    }

    /// Convenience for lifecycle transitions.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn record_transition(
        &mut self,
        intake_request_id: &str,
        actor_id: &str,
        from: &str,
        to: &str,
        source_reference: &str,
    ) -> Result<String, IntakeError> {
        let mut meta = Map::new();
        meta.insert("from".into(), Value::String(from.into()));
        meta.insert("to".into(), Value::String(to.into()));
        self.record(
            "intake_transition",
            intake_request_id,
            actor_id,
            &format!("intake lifecycle {from} -> {to}"),
            Some(source_reference),
            None,
            meta,
        )
    }

    /// Root path for diagnostics.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Helper used when only a single event is needed without chaining state.
///
/// # Errors
/// Returns persistence errors.
pub fn record_standalone_custody(
    quarantine_root: &Path,
    event_type: &str,
    intake_request_id: &str,
    actor_id: &str,
    reason: &str,
    source_reference: Option<&str>,
    destination_reference: Option<&str>,
    metadata: Map<String, Value>,
) -> Result<String, IntakeError> {
    let mut log = IntakeCustodyLog::open(quarantine_root)?;
    log.record(
        event_type,
        intake_request_id,
        actor_id,
        reason,
        source_reference,
        destination_reference,
        metadata,
    )
}

/// Build a small metadata map.
#[must_use]
pub fn meta_kv(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert((*k).into(), v.clone());
    }
    let _ = json!({});
    map
}
