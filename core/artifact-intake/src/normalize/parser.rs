//! EVTX normalize parser interface.

use chrono::Utc;
use hideeyesaw_policy::{
    content_scope, Action, AuthorizationServices, Caller, EnforcementPoint, ResourceAttributes,
    ResourceType,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::time::{Duration, Instant};
use thiserror::Error;

use crate::error::clip;
use crate::formats::binxml::{decode_event, EventDataEncoding};
use crate::hash::sha256_hex;
use crate::normalize::audit::{ParserAuditEvent, ParserAuditKind};
use crate::normalize::identity::{
    config_fingerprint, normalized_event_id, raw_record_hash, NORMALIZATION_VERSION, PARSER_NAME,
    PARSER_VERSION, SCHEMA_VERSION,
};
use crate::normalize::limits::ParserLimits;
use crate::normalize::ordering::sort_normalized_events;
use crate::normalize::source::{
    validate_source_reference, ReferenceKind, ReferenceStatus, SourceReference,
};
use crate::normalize::types::{
    EventDataEncodingLabel, EventDataEntry, EvtxParseResult, IntegrityStatus, NormalizedEvent,
    OffsetStatus, ParseStatus, ParserError, ParserErrorState, ParserRecoverability, ParserSeverity,
    ResourceLimitStatus, TimestampQuality,
};

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
const RECORD_MAGIC: &[u8] = &[0x2a, 0x2a, 0, 0];
const FILE_HEADER_LEN: usize = 128;
const HEADER_BLOCK_LEN: usize = 4_096;
const CHUNK_LEN: usize = 65_536;
const CHUNK_HEADER_LEN: usize = 512;
const RECORD_MIN_LEN: usize = 28;
const FILE_DIRTY: u32 = 1;
const CHUNK_NO_CRC: u32 = 4;
const FILETIME_MAX: u64 = 2_650_467_744_000_000_000;

/// Authorization and identity for a parse request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseRequest {
    /// Artifact id (must already be known to HideEyeSaw).
    pub artifact_id: String,
    /// Human-readable source reference (path or vault locator); never executed.
    pub source_artifact_reference: String,
    /// Declared SHA-256 of the EVTX bytes (optional; verified when present).
    pub declared_sha256: Option<String>,
    /// Case id for authorization.
    pub case_id: String,
    /// Actor performing the parse.
    pub actor_id: String,
    /// Optional approval id for gated actions.
    pub approval_id: Option<String>,
}

/// Parser configuration that participates in deterministic identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseConfig {
    /// Include EventData / UserData fields.
    pub include_event_data: bool,
    /// Include rendered message when present.
    pub include_rendered_message: bool,
    /// Sort output with the deterministic ordering contract.
    pub deterministic_order: bool,
    /// Resource limits.
    pub limits: ParserLimits,
    /// When true, stop after the first record failure (still records the failure).
    pub stop_on_record_failure: bool,
    /// Cooperative cancellation flag checked between records.
    #[serde(skip)]
    pub cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            include_event_data: true,
            include_rendered_message: true,
            deterministic_order: true,
            limits: ParserLimits::production(),
            stop_on_record_failure: false,
            cancelled: None,
        }
    }
}

/// Errors that prevent returning an [`EvtxParseResult`].
#[derive(Debug, Error)]
pub enum NormalizeError {
    /// Authorization denied.
    #[error(transparent)]
    Unauthorized(#[from] hideeyesaw_policy::AuthError),
    /// Request validation failure.
    #[error("invalid parse request: {0}")]
    InvalidRequest(String),
}

struct MemoryGuard {
    max: u64,
    used: Cell<u64>,
}

impl MemoryGuard {
    fn charge(&self, bytes: u64) -> Result<(), ()> {
        let total = self.used.get().saturating_add(bytes);
        if total > self.max {
            return Err(());
        }
        self.used.set(total);
        Ok(())
    }
}

/// Parse and normalize an authorized EVTX byte stream.
///
/// The original `evtx_bytes` slice is never modified. Content is never executed.
///
/// # Errors
/// Returns [`NormalizeError`] when authorization fails or the request is invalid.
/// Structural EVTX failures return an [`EvtxParseResult`] with a non-complete status.
pub fn parse_evtx_normalize(
    request: &ParseRequest,
    evtx_bytes: &[u8],
    config: &ParseConfig,
    authorization: &AuthorizationServices,
) -> Result<EvtxParseResult, NormalizeError> {
    validate_request(request)?;
    let parse_request_id = uuid::Uuid::now_v7().to_string();
    let measured = sha256_hex(evtx_bytes);
    let mut audit = Vec::new();

    authorize_parse(request, authorization, &measured)?;

    audit.push(ParserAuditEvent::new(
        &parse_request_id,
        &request.artifact_id,
        ParserAuditKind::ParseStarted,
        &request.actor_id,
        "authorized EVTX normalize started",
        Map::from_iter([
            ("source_sha256".into(), json!(measured)),
            (
                "source_reference".into(),
                json!(clip(&request.source_artifact_reference)),
            ),
        ]),
    ));

    let integrity = match &request.declared_sha256 {
        Some(declared) if declared == &measured => IntegrityStatus::Verified,
        Some(_) => {
            audit.push(ParserAuditEvent::new(
                &parse_request_id,
                &request.artifact_id,
                ParserAuditKind::IntegrityMismatch,
                &request.actor_id,
                "declared source hash does not match measured bytes",
                Map::new(),
            ));
            let mut result = base_result(
                &parse_request_id,
                request,
                &measured,
                config,
                IntegrityStatus::Mismatch,
            );
            result.parse_status = ParseStatus::Failed;
            result.errors.push(make_error(
                &parse_request_id,
                request,
                "integrity_mismatch",
                "declared source SHA-256 does not match measured EVTX bytes",
                None,
                None,
                None,
                ParserErrorState::IntegrityFailure,
                ParserSeverity::Critical,
                ParserRecoverability::NonRecoverable,
            ));
            result.error_count = 1;
            result.audit_events = audit;
            result.completed_at = Utc::now();
            return Ok(result);
        }
        None => IntegrityStatus::Unverified,
    };

    let mut result = base_result(&parse_request_id, request, &measured, config, integrity);
    let started = Instant::now();
    let memory = MemoryGuard {
        max: config.limits.max_parser_memory_bytes,
        used: Cell::new(evtx_bytes.len() as u64),
    };

    if evtx_bytes.len() as u64 > config.limits.max_evtx_file_size_bytes {
        return Ok(resource_stop(
            result,
            audit,
            request,
            &parse_request_id,
            "max_evtx_file_size_bytes",
            "EVTX file exceeds max_evtx_file_size_bytes",
        ));
    }

    if let Err(err) = parse_file(
        evtx_bytes,
        request,
        config,
        &parse_request_id,
        &measured,
        &memory,
        started,
        &mut result,
        &mut audit,
    ) {
        match err {
            RunStop::Resource { code, message } => {
                return Ok(resource_stop(
                    result,
                    audit,
                    request,
                    &parse_request_id,
                    code,
                    message,
                ));
            }
            RunStop::Cancelled => {
                result.parse_status = ParseStatus::Cancelled;
                result.warnings.push("parse cancelled".into());
            }
            RunStop::File { message, code } => {
                result.parse_status = if result.successfully_parsed_count > 0 {
                    ParseStatus::Partial
                } else {
                    ParseStatus::Failed
                };
                result.errors.push(make_error(
                    &parse_request_id,
                    request,
                    code,
                    &message,
                    None,
                    None,
                    None,
                    ParserErrorState::FileFailure,
                    ParserSeverity::Error,
                    ParserRecoverability::NonRecoverable,
                ));
                result.error_count = result.errors.len() as u64;
            }
        }
    }

    finalize_status(&mut result);
    if config.deterministic_order {
        result.records = sort_normalized_events(std::mem::take(&mut result.records));
    }
    audit.push(ParserAuditEvent::new(
        &parse_request_id,
        &request.artifact_id,
        ParserAuditKind::ParseCompleted,
        &request.actor_id,
        format!("parse finished as {}", result.parse_status.as_str()),
        Map::from_iter([
            ("parse_status".into(), json!(result.parse_status.as_str())),
            ("record_count".into(), json!(result.record_count)),
            (
                "successfully_parsed_count".into(),
                json!(result.successfully_parsed_count),
            ),
            (
                "failed_record_count".into(),
                json!(result.failed_record_count),
            ),
            (
                "skipped_record_count".into(),
                json!(result.skipped_record_count),
            ),
        ]),
    ));
    result.audit_events = audit;
    result.warning_count = result.warnings.len() as u64
        + result
            .records
            .iter()
            .map(|r| r.normalization_warnings.len() as u64)
            .sum::<u64>();
    result.error_count = result.errors.len() as u64;
    result.completed_at = Utc::now();
    // Original bytes are borrowed only; caller retains the artifact unchanged.
    let _ = evtx_bytes;
    Ok(result)
}

enum RunStop {
    Resource { code: &'static str, message: String },
    File { code: &'static str, message: String },
    Cancelled,
}

fn validate_request(request: &ParseRequest) -> Result<(), NormalizeError> {
    if request.artifact_id.trim().is_empty() {
        return Err(NormalizeError::InvalidRequest(
            "artifact_id required".into(),
        ));
    }
    if request.case_id.trim().is_empty() {
        return Err(NormalizeError::InvalidRequest("case_id required".into()));
    }
    if request.actor_id.trim().is_empty() {
        return Err(NormalizeError::InvalidRequest("actor_id required".into()));
    }
    Ok(())
}

fn authorize_parse(
    request: &ParseRequest,
    authorization: &AuthorizationServices,
    measured: &str,
) -> Result<(), NormalizeError> {
    let caller = match &request.approval_id {
        Some(id) => Caller::with_approval(&request.actor_id, id),
        None => Caller::from(request.actor_id.as_str()),
    };
    let resource = ResourceAttributes::new(
        ResourceType::Evidence,
        request.artifact_id.clone(),
        "normalized",
        chrono::DateTime::UNIX_EPOCH,
    )
    .in_case(&request.case_id);
    let described = json!({
        "action": "evtx.normalize",
        "artifact_id": request.artifact_id,
        "source_sha256": measured,
    });
    authorization.authorize(
        &caller,
        Action::EvidenceInspect,
        resource,
        &[content_scope(&described)?],
        "evtx.normalize",
        EnforcementPoint::Intake,
    )?;
    Ok(())
}

fn base_result(
    parse_request_id: &str,
    request: &ParseRequest,
    measured: &str,
    config: &ParseConfig,
    integrity: IntegrityStatus,
) -> EvtxParseResult {
    EvtxParseResult {
        schema_version: SCHEMA_VERSION.into(),
        parse_request_id: parse_request_id.into(),
        source_artifact_id: request.artifact_id.clone(),
        source_sha256: measured.into(),
        parser_name: PARSER_NAME.into(),
        parser_version: PARSER_VERSION.into(),
        normalization_version: NORMALIZATION_VERSION.into(),
        parse_status: ParseStatus::Complete,
        record_count: 0,
        successfully_parsed_count: 0,
        failed_record_count: 0,
        skipped_record_count: 0,
        warning_count: 0,
        error_count: 0,
        records: Vec::new(),
        errors: Vec::new(),
        warnings: Vec::new(),
        resource_limit_status: ResourceLimitStatus::WithinLimits,
        integrity_status: integrity,
        active_limits: config.limits.clone(),
        last_successful_sequence: None,
        first_failed_sequence: None,
        audit_events: Vec::new(),
        completed_at: Utc::now(),
    }
}

fn resource_stop(
    mut result: EvtxParseResult,
    mut audit: Vec<ParserAuditEvent>,
    request: &ParseRequest,
    parse_request_id: &str,
    code: &str,
    message: impl Into<String>,
) -> EvtxParseResult {
    let message = message.into();
    result.parse_status = ParseStatus::ResourceLimited;
    result.resource_limit_status = ResourceLimitStatus::Exceeded;
    result.errors.push(make_error(
        parse_request_id,
        request,
        code,
        &message,
        None,
        None,
        None,
        ParserErrorState::ResourceFailure,
        ParserSeverity::Error,
        ParserRecoverability::NonRecoverable,
    ));
    result.error_count = result.errors.len() as u64;
    audit.push(ParserAuditEvent::new(
        parse_request_id,
        &request.artifact_id,
        ParserAuditKind::ResourceLimited,
        &request.actor_id,
        message,
        Map::from_iter([("limit".into(), json!(code))]),
    ));
    finalize_status(&mut result);
    result.audit_events = audit;
    result.completed_at = Utc::now();
    result
}

fn finalize_status(result: &mut EvtxParseResult) {
    if matches!(
        result.parse_status,
        ParseStatus::Cancelled | ParseStatus::ResourceLimited | ParseStatus::Quarantined
    ) {
        return;
    }
    if result.failed_record_count > 0
        || result.skipped_record_count > 0
        || !result.errors.is_empty()
    {
        if result.successfully_parsed_count > 0 {
            result.parse_status = ParseStatus::Partial;
        } else if result.parse_status == ParseStatus::Complete {
            result.parse_status = ParseStatus::Failed;
        }
    } else if result.record_count == result.successfully_parsed_count {
        result.parse_status = ParseStatus::Complete;
    }
    // Fortress: never claim complete when failures/skips exist.
    if result.parse_status == ParseStatus::Complete
        && (result.failed_record_count > 0
            || result.skipped_record_count > 0
            || result.error_count > 0)
    {
        result.parse_status = ParseStatus::Partial;
    }
}

fn parse_file(
    bytes: &[u8],
    request: &ParseRequest,
    config: &ParseConfig,
    parse_request_id: &str,
    measured: &str,
    memory: &MemoryGuard,
    started: Instant,
    result: &mut EvtxParseResult,
    audit: &mut Vec<ParserAuditEvent>,
) -> Result<(), RunStop> {
    if bytes.len() < HEADER_BLOCK_LEN {
        return Err(RunStop::File {
            code: "truncated_header",
            message: "truncated EVTX header".into(),
        });
    }
    if !bytes.starts_with(EVTX_MAGIC) {
        return Err(RunStop::File {
            code: "missing_magic",
            message: "missing ElfFile magic".into(),
        });
    }
    let minor = u16_at(bytes, 36);
    let major = u16_at(bytes, 38);
    if major != 3 || minor > 2 {
        return Err(RunStop::File {
            code: "unsupported_version",
            message: format!("unsupported EVTX version {major}.{minor}"),
        });
    }
    if u32_at(bytes, 32) as usize != FILE_HEADER_LEN
        || usize::from(u16_at(bytes, 40)) != HEADER_BLOCK_LEN
    {
        return Err(RunStop::File {
            code: "invalid_header_size",
            message: "invalid EVTX header size".into(),
        });
    }
    let dirty = u32_at(bytes, 120) & FILE_DIRTY != 0;
    if crc32fast::hash(&bytes[..120]) != u32_at(bytes, 124) {
        if dirty {
            result
                .warnings
                .push("EVTX file header checksum mismatch (dirty file)".into());
        } else {
            return Err(RunStop::File {
                code: "header_checksum",
                message: "EVTX file header checksum mismatch".into(),
            });
        }
    }
    if dirty {
        result
            .warnings
            .push("EVTX file is flagged dirty; header counts may be stale".into());
    }

    let declared_chunks = usize::from(u16_at(bytes, 42));
    let body = &bytes[HEADER_BLOCK_LEN..];
    if body.len() / CHUNK_LEN < declared_chunks && !dirty {
        return Err(RunStop::File {
            code: "truncated_file",
            message: "EVTX file is shorter than its chunk count".into(),
        });
    }
    let whole_chunks = body.len() / CHUNK_LEN;
    if whole_chunks < declared_chunks {
        unparsed_range(
            result,
            request,
            parse_request_id,
            "missing_chunks",
            &format!("dirty EVTX file declares {declared_chunks} chunks but holds {whole_chunks}"),
            None,
        );
    }
    let trailing = body.len() % CHUNK_LEN;
    if trailing != 0 {
        unparsed_range(
            result,
            request,
            parse_request_id,
            "trailing_bytes",
            "trailing bytes after the last whole EVTX chunk were not parsed",
            Some((bytes.len() - trailing, trailing)),
        );
    }

    let fingerprint = config_fingerprint(
        config.include_event_data,
        config.include_rendered_message,
        config.limits.max_event_data_size,
        config.limits.max_rendered_message_size,
    );
    let mut sequence = 0_u64;

    for (index, chunk) in body.chunks_exact(CHUNK_LEN).enumerate() {
        check_time(started, config)?;
        check_cancelled(config)?;
        if chunk.starts_with(CHUNK_MAGIC) {
            let offset = HEADER_BLOCK_LEN + index * CHUNK_LEN;
            parse_chunk(
                chunk,
                offset,
                dirty,
                bytes.len() as u64,
                request,
                config,
                parse_request_id,
                measured,
                &fingerprint,
                memory,
                started,
                &mut sequence,
                result,
                audit,
            )?;
        } else if index < declared_chunks {
            return Err(RunStop::File {
                code: "missing_chunk_magic",
                message: format!("chunk {index} has no ElfChnk magic"),
            });
        } else if chunk.iter().any(|b| *b != 0) {
            unparsed_range(
                result,
                request,
                parse_request_id,
                "unrecognized_chunk",
                &format!("unrecognized data in chunk slot {index} was not parsed"),
                Some((HEADER_BLOCK_LEN + index * CHUNK_LEN, CHUNK_LEN)),
            );
        }
    }
    Ok(())
}

/// Report source bytes that could not be parsed. The error keeps the parse from being complete.
fn unparsed_range(
    result: &mut EvtxParseResult,
    request: &ParseRequest,
    parse_request_id: &str,
    code: &str,
    message: &str,
    range: Option<(usize, usize)>,
) {
    result.errors.push(make_error(
        parse_request_id,
        request,
        code,
        message,
        None,
        range.map(|(offset, _)| offset as u64),
        range.map(|(_, length)| length as u64),
        ParserErrorState::FileFailure,
        ParserSeverity::Error,
        ParserRecoverability::Recoverable,
    ));
}

fn parse_chunk(
    chunk: &[u8],
    chunk_offset: usize,
    dirty: bool,
    artifact_size: u64,
    request: &ParseRequest,
    config: &ParseConfig,
    parse_request_id: &str,
    measured: &str,
    fingerprint: &str,
    memory: &MemoryGuard,
    started: Instant,
    sequence: &mut u64,
    result: &mut EvtxParseResult,
    audit: &mut Vec<ParserAuditEvent>,
) -> Result<(), RunStop> {
    let free_space = u32_at(chunk, 48) as usize;
    if !(CHUNK_HEADER_LEN..=CHUNK_LEN).contains(&free_space) {
        return Err(RunStop::File {
            code: "invalid_free_space",
            message: format!("chunk at offset {chunk_offset} has an invalid free-space offset"),
        });
    }
    if u32_at(chunk, 120) & CHUNK_NO_CRC == 0 {
        let mut header = crc32fast::Hasher::new();
        header.update(&chunk[..120]);
        header.update(&chunk[128..CHUNK_HEADER_LEN]);
        if header.finalize() != u32_at(chunk, 124)
            || crc32fast::hash(&chunk[CHUNK_HEADER_LEN..free_space]) != u32_at(chunk, 52)
        {
            if dirty {
                result.warnings.push(format!(
                    "checksum mismatch in chunk at offset {chunk_offset}"
                ));
            } else {
                return Err(RunStop::File {
                    code: "chunk_checksum",
                    message: format!("checksum mismatch in chunk at offset {chunk_offset}"),
                });
            }
        }
    }

    let mut at = CHUNK_HEADER_LEN;
    while at < free_space {
        check_time(started, config)?;
        check_cancelled(config)?;
        let record = &chunk[at..free_space];
        let record_offset = chunk_offset + at;
        if record.len() < RECORD_MIN_LEN || !record.starts_with(RECORD_MAGIC) {
            fail_record(
                result,
                audit,
                request,
                parse_request_id,
                *sequence,
                None,
                Some(record_offset as u64),
                None,
                "corrupted_record",
                format!("corrupted EVTX record at offset {record_offset}"),
                true,
            )?;
            if config.stop_on_record_failure {
                return Err(RunStop::File {
                    code: "corrupted_record",
                    message: format!("corrupted EVTX record at offset {record_offset}"),
                });
            }
            // Cannot continue scanning this chunk safely without a valid size.
            return Err(RunStop::File {
                code: "corrupted_record",
                message: format!("corrupted EVTX record at offset {record_offset}"),
            });
        }
        let size = u32_at(record, 4) as usize;
        if !(RECORD_MIN_LEN..=record.len()).contains(&size)
            || u32_at(record, size - 4) as usize != size
        {
            fail_record(
                result,
                audit,
                request,
                parse_request_id,
                *sequence,
                Some(u64_at(record, 8)),
                Some(record_offset as u64),
                None,
                "invalid_record_length",
                format!("invalid EVTX record length at offset {record_offset}"),
                true,
            )?;
            return Err(RunStop::File {
                code: "invalid_record_length",
                message: format!("invalid EVTX record length at offset {record_offset}"),
            });
        }

        if result.record_count >= config.limits.max_record_count {
            return Err(RunStop::Resource {
                code: "max_record_count",
                message: "EVTX record count exceeds max_record_count".into(),
            });
        }

        // Binary XML name/template offsets are absolute within the EVTX chunk, so decode
        // against the chunk (not a record-only slice).
        match normalize_record(
            chunk,
            at,
            size,
            record_offset as u64,
            size as u64,
            artifact_size,
            *sequence,
            request,
            config,
            measured,
            fingerprint,
            memory,
        ) {
            Ok(event) => {
                if result.successfully_parsed_count >= config.limits.max_output_record_count {
                    result.skipped_record_count += 1;
                    result.record_count += 1;
                    result.warnings.push(format!(
                        "record sequence {} skipped: max_output_record_count reached",
                        *sequence
                    ));
                    if result.first_failed_sequence.is_none() {
                        result.first_failed_sequence = Some(*sequence);
                    }
                } else {
                    if memory.charge(estimate_event_cost(&event)).is_err() {
                        return Err(RunStop::Resource {
                            code: "max_parser_memory_bytes",
                            message: "accounted parser memory exceeds max_parser_memory_bytes"
                                .into(),
                        });
                    }
                    result.last_successful_sequence = Some(*sequence);
                    result.successfully_parsed_count += 1;
                    result.record_count += 1;
                    result.records.push(event);
                }
            }
            Err(RecordFail {
                record_id,
                code,
                message,
                recoverable,
            }) => {
                fail_record(
                    result,
                    audit,
                    request,
                    parse_request_id,
                    *sequence,
                    record_id,
                    Some(record_offset as u64),
                    Some(size as u64),
                    code,
                    message,
                    recoverable,
                )?;
                if config.stop_on_record_failure || !recoverable {
                    return Err(RunStop::File {
                        code,
                        message: clip(&format!("record failure at offset {record_offset}")),
                    });
                }
            }
        }
        *sequence += 1;
        at += size;
    }
    Ok(())
}

struct RecordFail {
    record_id: Option<u64>,
    code: &'static str,
    message: String,
    recoverable: bool,
}

fn normalize_record(
    chunk: &[u8],
    record_at: usize,
    record_size: usize,
    offset: u64,
    size: u64,
    artifact_size: u64,
    sequence: u64,
    request: &ParseRequest,
    config: &ParseConfig,
    measured: &str,
    fingerprint: &str,
    memory: &MemoryGuard,
) -> Result<NormalizedEvent, RecordFail> {
    let raw = &chunk[record_at..record_at + record_size];
    let number_in_file = u64_at(raw, 8);
    let filetime = u64_at(raw, 16);
    let (time_created, timestamp_quality) = match filetime_to_rfc3339(filetime) {
        Some(ts) => (Some(ts), TimestampQuality::Exact),
        None if filetime == 0 => (None, TimestampQuality::Unknown),
        None => (None, TimestampQuality::Invalid),
    };

    let decoded =
        decode_event(chunk, record_at + 24, record_at + record_size - 4, true).map_err(|err| {
            RecordFail {
                record_id: Some(number_in_file),
                code: "binxml_decode",
                message: format!("record {number_in_file}: {err}"),
                recoverable: true,
            }
        })?;

    let system = &decoded.system;
    let record_id_value = system
        .record_id
        .clone()
        .unwrap_or_else(|| number_in_file.to_string());
    let record_id_json = parse_number_or_string(&record_id_value);
    let event_id_json = system.event_id.as_ref().map(|v| parse_number_or_string(v));

    let hash = raw_record_hash(raw);
    if memory.charge(raw.len() as u64).is_err() {
        return Err(RecordFail {
            record_id: Some(number_in_file),
            code: "max_parser_memory_bytes",
            message: "raw record hash exceeded memory budget".into(),
            recoverable: false,
        });
    }

    let mut warnings: Vec<String> = decoded.warnings.iter().map(|w| (*w).to_string()).collect();
    if timestamp_quality == TimestampQuality::Invalid {
        warnings.push(format!("record {number_in_file} has an invalid timestamp"));
    }
    if system
        .record_id
        .as_ref()
        .is_some_and(|id| *id != number_in_file.to_string())
    {
        warnings.push(format!(
            "EventRecordID {record_id_value} differs from number-in-file {number_in_file}"
        ));
    }

    let mut number = |name: &str, text: Option<&String>| -> Option<u32> {
        let text = text?;
        let parsed = text.parse().ok();
        if parsed.is_none() {
            warnings.push(format!("{name} is not a 32-bit number: {}", clip(text)));
        }
        parsed
    };
    let event_version = number("event_version", system.event_version.as_ref());
    let level = number("level", system.level.as_ref());
    let task = number("task", system.task.as_ref());
    let opcode = number("opcode", system.opcode.as_ref());
    let process_id = number("process_id", system.process_id.as_ref());
    let thread_id = number("thread_id", system.thread_id.as_ref());

    let mut event_data = Vec::new();
    if config.include_event_data {
        let mut chars = 0_u64;
        for field in &decoded.event_data {
            let value_len = field.value.as_ref().map_or(0, String::len) as u64;
            chars = chars.saturating_add(value_len);
            if chars > config.limits.max_event_data_size {
                return Err(RecordFail {
                    record_id: Some(number_in_file),
                    code: "max_event_data_size",
                    message: format!(
                        "record {number_in_file}: event data exceeds max_event_data_size"
                    ),
                    recoverable: true,
                });
            }
            event_data.push(EventDataEntry {
                name: field.name.clone(),
                value: field.value.clone(),
                encoding: map_encoding(field.encoding),
                unavailable: field.value.is_none()
                    || field.encoding == EventDataEncoding::NullValue,
            });
        }
    } else if !decoded.event_data.is_empty() {
        warnings.push("event_data present but omitted by configuration".into());
    }

    let rendered_message = if config.include_rendered_message {
        if let Some(message) = &decoded.rendered_message {
            if message.len() as u64 > config.limits.max_rendered_message_size {
                return Err(RecordFail {
                    record_id: Some(number_in_file),
                    code: "max_rendered_message_size",
                    message: format!(
                        "record {number_in_file}: rendered message exceeds max_rendered_message_size"
                    ),
                    recoverable: true,
                });
            }
        }
        decoded.rendered_message.clone()
    } else {
        if decoded.rendered_message.is_some() {
            warnings.push("rendered_message present but omitted by configuration".into());
        }
        None
    };

    // Offsets from EVTX framing are exact when the record size validated.
    let mut source_reference = SourceReference::exact_offset(
        request.artifact_id.clone(),
        measured,
        system.channel.clone(),
        Some(record_id_value.clone()),
        offset,
        size,
        Some(hash.clone()),
        PARSER_VERSION,
        NORMALIZATION_VERSION,
        sequence,
    );
    if offset.saturating_add(size) > artifact_size {
        source_reference.offset_status = OffsetStatus::Invalid;
        source_reference.reference_status = ReferenceStatus::Invalid;
        source_reference.offset_unavailable_reason =
            Some("source offset range exceeds artifact size".into());
        warnings.push("source offset failed artifact bounds validation".into());
    }
    validate_source_reference(&source_reference, Some(artifact_size)).map_err(|err| {
        RecordFail {
            record_id: Some(number_in_file),
            code: "invalid_source_reference",
            message: err.to_string(),
            recoverable: true,
        }
    })?;

    let nid = normalized_event_id(
        &request.artifact_id,
        PARSER_VERSION,
        NORMALIZATION_VERSION,
        fingerprint,
        system.channel.as_deref(),
        Some(&record_id_value),
        Some(offset),
        sequence,
        Some(&hash),
    );

    Ok(NormalizedEvent {
        normalized_event_id: nid,
        source_artifact_id: request.artifact_id.clone(),
        schema_version: SCHEMA_VERSION.into(),
        channel: system.channel.clone(),
        provider_name: system.provider.clone(),
        provider_guid: system.provider_guid.clone(),
        event_id: event_id_json,
        event_version,
        level,
        task,
        opcode,
        keywords: system.keywords.clone(),
        record_id: Some(record_id_json),
        source_offset: Some(offset),
        source_length: Some(size),
        offset_status: source_reference.offset_status,
        offset_unavailable_reason: source_reference.offset_unavailable_reason.clone(),
        time_created,
        time_created_filetime: Some(filetime),
        timestamp_quality,
        computer: system.computer.clone(),
        user_identifier: system.user_identifier.clone(),
        process_id,
        thread_id,
        activity_id: system.activity_id.clone(),
        related_activity_id: system.related_activity_id.clone(),
        event_data,
        rendered_message,
        raw_record_reference: source_reference.raw_record_reference_string(),
        raw_record_hash: Some(hash),
        parser_name: PARSER_NAME.into(),
        parser_version: PARSER_VERSION.into(),
        normalization_version: NORMALIZATION_VERSION.into(),
        source_order: sequence,
        parser_sequence: sequence,
        source_reference,
        normalization_warnings: warnings,
        created_at: Utc::now(),
    })
}

fn fail_record(
    result: &mut EvtxParseResult,
    audit: &mut Vec<ParserAuditEvent>,
    request: &ParseRequest,
    parse_request_id: &str,
    sequence: u64,
    record_id: Option<u64>,
    offset: Option<u64>,
    length: Option<u64>,
    code: &'static str,
    message: impl Into<String>,
    recoverable: bool,
) -> Result<(), RunStop> {
    let message = message.into();
    result.failed_record_count += 1;
    result.record_count += 1;
    if result.first_failed_sequence.is_none() {
        result.first_failed_sequence = Some(sequence);
    }
    result.errors.push(make_error(
        parse_request_id,
        request,
        code,
        &message,
        record_id.map(Into::into),
        offset,
        length,
        ParserErrorState::RecordFailure,
        ParserSeverity::Error,
        if recoverable {
            ParserRecoverability::Recoverable
        } else {
            ParserRecoverability::NonRecoverable
        },
    ));
    audit.push(ParserAuditEvent::new(
        parse_request_id,
        &request.artifact_id,
        ParserAuditKind::RecordFailed,
        &request.actor_id,
        clip(&message),
        Map::from_iter([
            ("error_code".into(), json!(code)),
            ("parser_sequence".into(), json!(sequence)),
            ("source_offset".into(), json!(offset)),
        ]),
    ));
    let _ = ReferenceKind::ByteOffset;
    Ok(())
}

fn make_error(
    parse_request_id: &str,
    request: &ParseRequest,
    code: &str,
    message: &str,
    record_id: Option<Value>,
    source_offset: Option<u64>,
    source_length: Option<u64>,
    parser_state: ParserErrorState,
    severity: ParserSeverity,
    recoverability: ParserRecoverability,
) -> ParserError {
    ParserError {
        schema_version: SCHEMA_VERSION.into(),
        error_id: uuid::Uuid::now_v7().to_string(),
        parse_request_id: parse_request_id.into(),
        source_artifact_id: request.artifact_id.clone(),
        error_code: code.into(),
        error_message: clip(message),
        record_id,
        source_offset,
        source_length,
        parser_state,
        severity,
        recoverability,
        created_at: Utc::now(),
    }
}

fn map_encoding(encoding: EventDataEncoding) -> EventDataEncodingLabel {
    match encoding {
        EventDataEncoding::Utf16 => EventDataEncodingLabel::Utf16,
        EventDataEncoding::TypedString => EventDataEncodingLabel::TypedString,
        EventDataEncoding::Hex => EventDataEncodingLabel::Hex,
        EventDataEncoding::NullValue => EventDataEncodingLabel::NullValue,
        EventDataEncoding::Unsupported => EventDataEncodingLabel::Unsupported,
    }
}

fn parse_number_or_string(text: &str) -> Value {
    text.parse::<u64>()
        .map_or_else(|_| Value::String(text.to_string()), Value::from)
}

fn estimate_event_cost(event: &NormalizedEvent) -> u64 {
    512 + event
        .event_data
        .iter()
        .map(|f| f.value.as_ref().map_or(0, String::len) as u64)
        .sum::<u64>()
        + event.rendered_message.as_ref().map_or(0, String::len) as u64
}

fn check_time(started: Instant, config: &ParseConfig) -> Result<(), RunStop> {
    if started.elapsed() > Duration::from_secs(config.limits.max_processing_time_seconds) {
        return Err(RunStop::Resource {
            code: "max_processing_time_seconds",
            message: "processing time exceeded max_processing_time_seconds".into(),
        });
    }
    Ok(())
}

fn check_cancelled(config: &ParseConfig) -> Result<(), RunStop> {
    if config
        .cancelled
        .as_ref()
        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    {
        return Err(RunStop::Cancelled);
    }
    Ok(())
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_at(bytes, at)) | u64::from(u32_at(bytes, at + 4)) << 32
}

fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    const EPOCH_DIFF_SECONDS: i64 = 11_644_473_600;
    if filetime == 0 || filetime >= FILETIME_MAX {
        return None;
    }
    let seconds = i64::try_from(filetime / 10_000_000).ok()? - EPOCH_DIFF_SECONDS;
    let nanos = u32::try_from(filetime % 10_000_000).ok()? * 100;
    chrono::DateTime::from_timestamp(seconds, nanos)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}
