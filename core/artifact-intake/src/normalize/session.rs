//! Authorized parse and export sessions over one workspace.

use hideeyesaw_domain::{ArtifactLifecycle, EntityId};
use hideeyesaw_policy::{
    content_scope, Action, AuthError, AuthorizationServices, Caller, DecisionEffect,
    EnforcementPoint, ResourceAttributes, ResourceType, Subject,
};
use hideeyesaw_vault::{ChainEventType, Vault, VaultError};
use rustix::fs::{flock, FlockOperation};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use super::audit::{ParserAuditEvent, ParserAuditKind};
use super::parser::{run, ParseConfig, ParseRequest, Source};
use super::types::EvtxParseResult;
use crate::custody::{read_chain, CustodyChain, CustodyDetails};
use crate::error::clip;
use crate::guard::JobSlot;
use crate::hash::sha256_hex;

/// Errors that prevent returning an [`EvtxParseResult`].
#[derive(Debug, Error)]
pub enum NormalizeError {
    /// Authorization denied.
    #[error(transparent)]
    Unauthorized(#[from] AuthError),
    /// Request validation failure.
    #[error("invalid parse request: {0}")]
    InvalidRequest(String),
    /// The vault refused or could not serve the artifact.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The attempt could not be recorded, so its outcome is not returned.
    #[error("parse could not be recorded: {0}")]
    Custody(String),
}

/// Parses and exports EVTX evidence for authorized callers.
///
/// Every parse gets a chain-of-custody file in the workspace, and every export of that parse is
/// added to it. Concurrent parses are limited across all processes that share the workspace.
pub struct Normalizer<'a> {
    pub(super) authorization: &'a AuthorizationServices,
    jobs: PathBuf,
    custody: PathBuf,
    pub(super) exports: PathBuf,
}

impl<'a> Normalizer<'a> {
    /// Open the session directories under `workspace`.
    ///
    /// # Errors
    /// Returns an error when the directories cannot be created.
    pub fn new(
        workspace: &Path,
        authorization: &'a AuthorizationServices,
    ) -> Result<Self, NormalizeError> {
        let session = Self {
            authorization,
            jobs: workspace.join("temporary").join("normalize"),
            custody: workspace.join("custody"),
            exports: workspace.join("exports"),
        };
        for dir in [&session.jobs, &session.custody, &session.exports] {
            fs::create_dir_all(dir)
                .map_err(|err| NormalizeError::Custody(format!("workspace: {err}")))?;
        }
        Ok(session)
    }

    /// Path of a parse's custody chain.
    #[must_use]
    pub fn chain_path(&self, parse_request_id: &str) -> PathBuf {
        self.custody.join(format!("{parse_request_id}.chain.jsonl"))
    }

    /// Parse an artifact held in the vault.
    ///
    /// The case, hash and size come from the vault's own record. A quarantined artifact is never
    /// read: callers who may inspect it get a `quarantined` result, and others are refused.
    ///
    /// # Errors
    /// Returns [`NormalizeError`] when the caller is not authorized or nothing can be recorded.
    pub fn parse_vaulted(
        &self,
        vault: &mut Vault,
        artifact_id: EntityId,
        caller: &Caller,
        config: &ParseConfig,
    ) -> Result<EvtxParseResult, NormalizeError> {
        let artifact = vault.retrieve_metadata(artifact_id, caller.clone())?;
        let request = ParseRequest {
            artifact_id: artifact_id.to_string(),
            source_artifact_reference: format!("vault:{artifact_id}"),
            declared_sha256: Some(artifact.sha256.to_string()),
            case_id: vault.artifact_case(artifact_id, caller.clone())?,
            actor_id: caller.actor_id.clone(),
            approval_id: caller.approval_id.clone(),
        };
        let sha256 = artifact.sha256.to_string();
        if artifact.lifecycle_state == ArtifactLifecycle::Quarantined {
            return self.parse(&request, &Source::Quarantined, &sha256, config);
        }
        if artifact.size_bytes > config.limits.max_evtx_file_size_bytes {
            return self.parse(&request, &Source::TooLarge, &sha256, config);
        }
        match vault.retrieve_artifact(artifact_id, caller.clone()) {
            Ok(bytes) => self.parse_bytes(&request, &bytes, config),
            Err(VaultError::IntegrityMismatch(_)) => {
                self.parse(&request, &Source::Altered, &sha256, config)
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Parse EVTX bytes the caller already holds.
    ///
    /// The caller states which case the bytes belong to. Use [`Self::parse_vaulted`] for stored
    /// evidence, where the vault's record decides. The bytes are only borrowed, never changed.
    ///
    /// # Errors
    /// Returns [`NormalizeError`] when the caller is not authorized, the request is invalid, or
    /// nothing can be recorded. Damaged input yields a result that is not `complete`.
    pub fn parse_bytes(
        &self,
        request: &ParseRequest,
        bytes: &[u8],
        config: &ParseConfig,
    ) -> Result<EvtxParseResult, NormalizeError> {
        self.parse(request, &Source::Bytes(bytes), &sha256_hex(bytes), config)
    }

    fn parse(
        &self,
        request: &ParseRequest,
        source: &Source<'_>,
        sha256: &str,
        config: &ParseConfig,
    ) -> Result<EvtxParseResult, NormalizeError> {
        for (name, value) in [
            ("artifact_id", &request.artifact_id),
            ("case_id", &request.case_id),
            ("actor_id", &request.actor_id),
        ] {
            if value.trim().is_empty() {
                return Err(NormalizeError::InvalidRequest(format!("{name} required")));
            }
        }
        let caller = Caller {
            actor_id: request.actor_id.clone(),
            approval_id: request.approval_id.clone(),
        };
        let described = json!({
            "action": "evtx.normalize",
            "artifact_id": request.artifact_id,
            "source_sha256": sha256,
        });
        let actor = self.authorize(
            &caller,
            Action::EvidenceInspect,
            &request.artifact_id,
            &request.case_id,
            &described,
            "evtx.normalize",
        )?;

        let id = uuid::Uuid::now_v7().to_string();
        let started = ParserAuditEvent::new(
            &id,
            &request.artifact_id,
            ParserAuditKind::ParseStarted,
            &request.actor_id,
            "authorized EVTX normalize started",
            [
                ("case_id", json!(clip(&request.case_id))),
                ("source_sha256", json!(sha256)),
                (
                    "source_reference",
                    json!(clip(&request.source_artifact_reference)),
                ),
            ],
        );
        let custody = |err: crate::IntakeError| NormalizeError::Custody(err.to_string());
        let mut chain = CustodyChain::create(self.chain_path(&id)).map_err(custody)?;
        chain
            .append_all(actor_of(&actor), vec![custody_event(&started)])
            .map_err(custody)?;

        let slot = JobSlot::acquire(&self.jobs, config.limits.max_concurrent_parsing_jobs);
        let source = match &slot {
            Ok(_) => source,
            Err(crate::IntakeError::Quarantined { .. }) => &Source::Busy,
            Err(err) => return Err(NormalizeError::Custody(err.to_string())),
        };
        let mut result = run(request, source, sha256, config, &id);
        chain
            .append_all(
                actor_of(&actor),
                result.audit_events.iter().map(custody_event).collect(),
            )
            .map_err(custody)?;
        result.audit_events.insert(0, started);
        Ok(result)
    }

    pub(super) fn authorize(
        &self,
        caller: &Caller,
        action: Action,
        artifact_id: &str,
        case_id: &str,
        described: &Value,
        purpose: &str,
    ) -> Result<Subject, AuthError> {
        self.authorization.authorize(
            caller,
            action,
            evidence(artifact_id, case_id),
            &[content_scope(described)?],
            purpose,
            EnforcementPoint::Intake,
        )
    }

    /// Case and artifact recorded when the parse started.
    pub(super) fn recorded_parse(&self, id: &str) -> Result<(String, String), String> {
        let chain = read_chain(&self.chain_path(id)).map_err(|err| err.to_string())?;
        let first = chain.first().ok_or("custody chain is empty")?;
        let text = |key: &str| {
            first
                .metadata
                .as_map()
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        text("case_id")
            .zip(text("source_artifact_id"))
            .ok_or_else(|| "custody chain does not describe a parse".into())
    }

    /// Add an event to a parse's chain, unless its actor may not even see the evidence.
    pub(super) fn record_export(
        &self,
        event: &ParserAuditEvent,
        case_id: &str,
    ) -> Result<(), String> {
        let decision = self.authorization.decide(
            &Caller::from(event.actor_id.as_str()),
            Action::EvidenceInspect,
            evidence(&event.source_artifact_id, case_id),
            &[],
            "evtx.export",
            EnforcementPoint::Intake,
        );
        if decision.effect != DecisionEffect::Allow {
            return Ok(());
        }
        let actor = self
            .authorization
            .subject(&event.actor_id)
            .map_err(|err| err.to_string())?;
        let path = self.chain_path(&event.parse_request_id);
        // Exports of one parse may run at the same time, and each link names the one before it.
        let lock = fs::File::open(&path).map_err(|err| err.to_string())?;
        flock(&lock, FlockOperation::LockExclusive).map_err(|err| err.to_string())?;
        CustodyChain::open(path)
            .and_then(|mut chain| chain.append_all(actor_of(&actor), vec![custody_event(event)]))
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

fn evidence(artifact_id: &str, case_id: &str) -> ResourceAttributes {
    ResourceAttributes::new(
        ResourceType::Evidence,
        artifact_id,
        "normalized",
        chrono::DateTime::UNIX_EPOCH,
    )
    .in_case(case_id)
}

fn actor_of(subject: &Subject) -> (hideeyesaw_vault::ActorType, &str) {
    (subject.subject_type.into(), &subject.subject_id)
}

fn custody_event(event: &ParserAuditEvent) -> (ChainEventType, String, CustodyDetails) {
    let kind = match event.kind {
        ParserAuditKind::ParseStarted => ChainEventType::Accessed,
        ParserAuditKind::IntegrityMismatch => ChainEventType::IntegrityCheckFailed,
        ParserAuditKind::ExportCompleted => ChainEventType::Exported,
        _ => ChainEventType::Annotated,
    };
    let mut metadata = event.metadata.clone();
    for (key, value) in [
        ("audit_event_id", &event.event_id),
        ("parse_request_id", &event.parse_request_id),
        ("source_artifact_id", &event.source_artifact_id),
        ("detail", &event.reason),
    ] {
        metadata.insert(key.into(), json!(clip(value)));
    }
    let details = CustodyDetails {
        metadata,
        ..CustodyDetails::default()
    };
    (kind, format!("evtx.{}", event.kind.as_str()), details)
}
