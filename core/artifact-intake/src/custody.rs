//! Chain-of-custody log for intake requests.
//!
//! Every intake request owns one hash-linked chain of vault
//! [`ChainOfCustodyEvent`]s. Later quarantine decisions reopen and extend the
//! same chain, so [`hideeyesaw_vault::chain::validate_chain`] covers a request
//! from receipt through review.

use crate::error::IntakeError;
use chrono::Utc;
use hideeyesaw_domain::{Metadata, Sha256Hex};
use hideeyesaw_vault::chain::{build_chain_event, validate_chain};
use hideeyesaw_vault::{ActorType, ChainEventType, ChainOfCustodyEvent};
use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Longest reason or reference accepted by the custody event schema.
const MAX_TEXT_CHARS: usize = 2_048;

/// Append-only custody chain for one intake request.
#[derive(Debug)]
pub struct IntakeCustodyLog {
    dir: PathBuf,
    intake_request_id: String,
    next_sequence: usize,
    previous_hash: Option<Sha256Hex>,
}

impl IntakeCustodyLog {
    /// Open the chain for `intake_request_id`, creating it when absent.
    ///
    /// # Errors
    /// Fails on persistence errors or when the stored chain does not validate.
    pub fn open(quarantine_root: &Path, intake_request_id: &str) -> Result<Self, IntakeError> {
        let events = load_custody_chain(quarantine_root, intake_request_id)?;
        let report = validate_chain(&events);
        if !report.valid {
            return Err(IntakeError::Persistence(format!(
                "custody chain is broken: {}",
                report.break_description.unwrap_or_default()
            )));
        }
        let dir = chain_dir(quarantine_root, intake_request_id)?;
        fs::create_dir_all(&dir)
            .map_err(|err| IntakeError::Persistence(format!("custody mkdir: {err}")))?;
        Ok(Self {
            dir,
            intake_request_id: intake_request_id.to_string(),
            next_sequence: events.len(),
            previous_hash: events.last().map(|event| event.event_hash.clone()),
        })
    }

    /// Stable reference to this chain.
    #[must_use]
    pub fn reference(&self) -> String {
        format!("custody://intake/{}", self.intake_request_id)
    }

    /// Append one event.
    ///
    /// # Errors
    /// Returns persistence errors; an existing event is never overwritten.
    pub fn record(
        &mut self,
        event_type: ChainEventType,
        (actor_type, actor_id): (ActorType, &str),
        reason: &str,
        source_reference: Option<&str>,
        destination_reference: Option<&str>,
        mut metadata: Map<String, Value>,
    ) -> Result<(), IntakeError> {
        metadata.insert(
            "intake_request_id".into(),
            Value::String(self.intake_request_id.clone()),
        );
        let event = build_chain_event(
            event_type,
            None,
            None,
            actor_type,
            actor_id,
            Utc::now(),
            clamp_text(reason),
            source_reference.map(clamp_text),
            destination_reference.map(clamp_text),
            self.previous_hash.clone(),
            Metadata::from_map(metadata)
                .map_err(|err| IntakeError::Persistence(format!("custody metadata: {err}")))?,
            None,
        )
        .map_err(|err| IntakeError::Persistence(format!("custody event: {err}")))?;
        let text = hideeyesaw_domain::canonicalize(&event)
            .map_err(|err| IntakeError::Persistence(format!("custody canonicalize: {err}")))?;
        let path = self.dir.join(format!("{:08}.json", self.next_sequence));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|err| IntakeError::Persistence(format!("custody write: {err}")))?;
        self.next_sequence += 1;
        self.previous_hash = Some(event.event_hash);
        Ok(())
    }
}

/// Load the custody chain for an intake request, oldest event first.
///
/// # Errors
/// Returns persistence errors for unreadable or malformed events.
pub fn load_custody_chain(
    quarantine_root: &Path,
    intake_request_id: &str,
) -> Result<Vec<ChainOfCustodyEvent>, IntakeError> {
    let dir = chain_dir(quarantine_root, intake_request_id)?;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(IntakeError::Persistence(format!("custody list: {err}"))),
    };
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| IntakeError::Persistence(format!("custody list: {err}")))?;
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let text = fs::read_to_string(path)
                .map_err(|err| IntakeError::Persistence(format!("custody read: {err}")))?;
            serde_json::from_str(&text)
                .map_err(|err| IntakeError::Persistence(format!("custody parse: {err}")))
        })
        .collect()
}

fn chain_dir(quarantine_root: &Path, intake_request_id: &str) -> Result<PathBuf, IntakeError> {
    require_uuid(intake_request_id, "intake_request_id")?;
    Ok(quarantine_root
        .join("audit")
        .join("custody")
        .join(intake_request_id))
}

/// Require an identifier to be a UUID before it becomes part of a path.
pub(crate) fn require_uuid(value: &str, field: &str) -> Result<(), IntakeError> {
    uuid::Uuid::try_parse(value)
        .map(|_| ())
        .map_err(|_| IntakeError::UnsafePath(format!("{field} must be a UUID")))
}

/// Bound text to the schema maximum without splitting a character.
pub(crate) fn clamp_text(text: &str) -> String {
    text.chars().take(MAX_TEXT_CHARS).collect()
}
