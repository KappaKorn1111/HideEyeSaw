//! Append-only chain-of-custody files built from the vault's event type and hash links.

use crate::error::IntakeError;
use hideeyesaw_domain::{Metadata, Sha256Hex};
use hideeyesaw_vault::{
    build_chain_event, validate_chain, ActorType, ChainEventType, ChainOfCustodyEvent,
};
use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// One hash-linked chain stored as JSON Lines.
#[derive(Debug)]
pub struct CustodyChain {
    path: PathBuf,
    last: Option<Sha256Hex>,
}

/// Details of a custody event beyond who did what.
#[derive(Debug, Default)]
pub struct CustodyDetails {
    /// Where the object came from.
    pub source: Option<String>,
    /// Where the object went.
    pub destination: Option<String>,
    /// Non-secret event metadata.
    pub metadata: Map<String, Value>,
}

impl CustodyChain {
    /// Start a new chain; an existing file is never replaced.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn create(path: PathBuf) -> Result<Self, IntakeError> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(io)?;
        Ok(Self { path, last: None })
    }

    /// Open an existing chain after validating every link.
    ///
    /// # Errors
    /// Returns an error when the file is missing, unreadable, empty, or broken.
    pub fn open(path: PathBuf) -> Result<Self, IntakeError> {
        let events = read_chain(&path)?;
        let last = events.last().map(|event| event.event_hash.clone());
        if last.is_none() {
            return Err(IntakeError::Persistence("custody chain is empty".into()));
        }
        Ok(Self { path, last })
    }

    /// Append one event and flush it to disk. Returns the event id.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn append(
        &mut self,
        event_type: ChainEventType,
        actor: (ActorType, &str),
        reason: &str,
        details: CustodyDetails,
    ) -> Result<String, IntakeError> {
        let mut ids = self.append_all(actor, vec![(event_type, reason.into(), details)])?;
        Ok(ids.remove(0))
    }

    /// Append several events by one actor with a single flush. Returns their ids in order.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn append_all(
        &mut self,
        (actor_type, actor_id): (ActorType, &str),
        events: Vec<(ChainEventType, String, CustodyDetails)>,
    ) -> Result<Vec<String>, IntakeError> {
        let broken = |err: String| IntakeError::Persistence(format!("custody event: {err}"));
        let mut last = self.last.clone();
        let (mut ids, mut lines) = (Vec::new(), Vec::new());
        for (event_type, reason, details) in events {
            let event = build_chain_event(
                event_type,
                None,
                None,
                actor_type,
                actor_id,
                chrono::Utc::now(),
                &reason,
                details.source,
                details.destination,
                last,
                Metadata::from_map(details.metadata).map_err(|err| broken(err.to_string()))?,
                None,
            )
            .map_err(|err| broken(err.to_string()))?;
            serde_json::to_writer(&mut lines, &event).map_err(|err| broken(err.to_string()))?;
            lines.push(b'\n');
            last = Some(event.event_hash);
            ids.push(event.event_id.to_string());
        }
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(io)?;
        file.write_all(&lines)
            .and_then(|()| file.sync_data())
            .map_err(io)?;
        self.last = last;
        Ok(ids)
    }
}

/// Read and validate a chain.
///
/// # Errors
/// Returns an error when the file cannot be read or any hash link is broken.
pub fn read_chain(path: &Path) -> Result<Vec<ChainOfCustodyEvent>, IntakeError> {
    let text = fs::read_to_string(path).map_err(io)?;
    let events = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<ChainOfCustodyEvent>, _>>()
        .map_err(|err| IntakeError::Persistence(format!("custody chain is unreadable: {err}")))?;
    let report = validate_chain(&events);
    if !report.valid {
        return Err(IntakeError::Persistence(format!(
            "custody chain is broken: {}",
            report.break_description.unwrap_or_default()
        )));
    }
    Ok(events)
}

fn io(err: std::io::Error) -> IntakeError {
    IntakeError::Persistence(format!("custody chain: {err}"))
}
