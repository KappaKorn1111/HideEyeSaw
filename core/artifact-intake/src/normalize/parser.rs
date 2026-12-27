//! EVTX framing, record normalization, and accounting for every byte that was not parsed.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::clip;
use crate::formats::binxml::{
    decode_event, EventDataEncoding, EventDataField, ValueLimits, EVENT_DATA_LIMIT,
    FIELD_COUNT_LIMIT, MESSAGE_LIMIT,
};
use crate::normalize::audit::{ParserAuditEvent, ParserAuditKind};
use crate::normalize::identity::{
    config_fingerprint, normalized_event_id, raw_record_hash, NORMALIZATION_VERSION, PARSER_NAME,
    PARSER_VERSION, SCHEMA_VERSION,
};
use crate::normalize::limits::ParserLimits;
use crate::normalize::ordering::compare_normalized_events;
use crate::normalize::source::{validate_normalized_event, SourceReference};
use crate::normalize::types::{
    EventDataEncodingLabel, EventDataEntry, EvtxParseResult, IntegrityStatus, NormalizedEvent,
    ParseStatus, ParserError, ParserErrorState, ParserRecoverability, ParserSeverity,
    ResourceLimitStatus, TimestampQuality,
};

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
const RECORD_MAGIC: &[u8] = &[0x2a, 0x2a, 0, 0];
const FILE_HEADER_LEN: usize = 128;
const HEADER_BLOCK_LEN: usize = 4_096;
const CHUNK_LEN: usize = 65_536;
const CHUNK_HEADER_LEN: usize = 512;
const RECORD_HEADER_LEN: usize = 24;
const RECORD_MIN_LEN: usize = 28;
const FILE_DIRTY: u32 = 1;
const CHUNK_NO_CRC: u32 = 4;
const FILETIME_MAX: u64 = 2_650_467_744_000_000_000;
/// Accounted size of an error and its audit event.
const ERROR_COST: usize = 2_048;

/// Authorization and identity for a parse request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseRequest {
    /// Artifact id (must already be known to HideEyeSaw).
    pub artifact_id: String,
    /// Human-readable source reference (path or vault locator); never opened or executed.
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
    pub cancelled: Option<Arc<AtomicBool>>,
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

/// What a parse has to work with.
pub(super) enum Source<'a> {
    Bytes(&'a [u8]),
    /// The recorded size is over the limit, so the content was not read.
    TooLarge,
    /// The vault holds the artifact in quarantine and did not release it.
    Quarantined,
    /// The stored content no longer matches its recorded hash.
    Altered,
    /// Every parsing job slot is taken.
    Busy,
}

/// Why a parse ended before the end of the file.
enum Stop {
    Resource(&'static str),
    Cancelled,
    RecordFailure,
}

type Flow = Result<(), Stop>;

struct RecordFailure {
    code: &'static str,
    message: String,
}

/// Parse `source` and account for everything in it. Never panics.
pub(super) fn run(
    request: &ParseRequest,
    source: &Source<'_>,
    sha256: &str,
    config: &ParseConfig,
    parse_request_id: &str,
) -> EvtxParseResult {
    let mut run = Run::new(request, sha256, config, parse_request_id);
    match source {
        Source::Bytes(bytes) => run.bytes(bytes),
        Source::TooLarge => run.stop(&Stop::Resource("max_evtx_file_size_bytes"), None),
        Source::Busy => run.stop(&Stop::Resource("max_concurrent_parsing_jobs"), None),
        Source::Quarantined => {
            run.result.integrity_status = IntegrityStatus::Unavailable;
            run.ending = Some(ParseStatus::Quarantined);
            run.file_error(
                "artifact_quarantined",
                "the artifact is quarantined and was not read",
                None,
            );
        }
        Source::Altered => run.integrity_failure("stored content no longer matches its hash"),
    }
    run.finish()
}

struct Run<'a> {
    request: &'a ParseRequest,
    config: &'a ParseConfig,
    fingerprint: String,
    started: Instant,
    memory: u64,
    sequence: u64,
    /// Offset of the next byte to parse.
    position: usize,
    /// Status decided by how the parse ended rather than by its counts.
    ending: Option<ParseStatus>,
    result: EvtxParseResult,
}

impl<'a> Run<'a> {
    fn new(
        request: &'a ParseRequest,
        sha256: &str,
        config: &'a ParseConfig,
        parse_request_id: &str,
    ) -> Self {
        Self {
            request,
            config,
            fingerprint: config_fingerprint(
                config.include_event_data,
                config.include_rendered_message,
                config.limits.max_event_data_size,
                config.limits.max_rendered_message_size,
            ),
            started: Instant::now(),
            memory: 0,
            sequence: 0,
            position: 0,
            ending: None,
            result: EvtxParseResult {
                schema_version: SCHEMA_VERSION.into(),
                parse_request_id: parse_request_id.into(),
                case_id: request.case_id.clone(),
                source_artifact_id: request.artifact_id.clone(),
                source_sha256: sha256.into(),
                parser_name: PARSER_NAME.into(),
                parser_version: PARSER_VERSION.into(),
                normalization_version: NORMALIZATION_VERSION.into(),
                parse_status: ParseStatus::Failed,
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
                integrity_status: IntegrityStatus::Unverified,
                active_limits: config.limits.clone(),
                last_successful_sequence: None,
                first_failed_sequence: None,
                audit_events: Vec::new(),
                completed_at: Utc::now(),
            },
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        if let Some(declared) = &self.request.declared_sha256 {
            if !declared.eq_ignore_ascii_case(&self.result.source_sha256) {
                self.integrity_failure("declared SHA-256 does not match the EVTX bytes");
                return;
            }
            self.result.integrity_status = IntegrityStatus::Verified;
        }
        if bytes.len() as u64 > self.config.limits.max_evtx_file_size_bytes {
            self.stop(
                &Stop::Resource("max_evtx_file_size_bytes"),
                Some(bytes.len()),
            );
            return;
        }
        self.contain(bytes.len(), |run| run.file(bytes));
    }

    /// Run a parsing step so that a defect in it cannot lose the records already parsed.
    fn contain(&mut self, size: usize, step: impl FnOnce(&mut Self) -> Flow) {
        match catch_unwind(AssertUnwindSafe(|| step(self))) {
            Ok(Ok(())) => {}
            Ok(Err(stop)) => self.stop(&stop, Some(size)),
            Err(_) => {
                let rest = self.rest(size);
                self.first_failure();
                self.file_error("parser_defect", "the parser stopped unexpectedly", rest);
            }
        }
    }

    /// Range from the first unparsed byte to the end of the file.
    fn rest(&self, size: usize) -> Option<(usize, usize)> {
        Some((self.position, size.checked_sub(self.position)?))
    }

    fn first_failure(&mut self) {
        self.result
            .first_failed_sequence
            .get_or_insert(self.sequence);
    }

    fn stop(&mut self, stop: &Stop, size: Option<usize>) {
        let rest = size.and_then(|size| self.rest(size));
        if size.is_some() {
            self.first_failure();
        }
        match stop {
            Stop::Resource(limit) => {
                self.ending = Some(ParseStatus::ResourceLimited);
                self.limit_reached(limit, rest);
            }
            Stop::Cancelled => {
                self.ending = Some(ParseStatus::Cancelled);
                self.file_error(
                    "cancelled",
                    "the parse was cancelled before the end of the file",
                    rest,
                );
            }
            Stop::RecordFailure => self.file_error(
                "stopped_on_record_failure",
                "the parse was configured to stop at the first failed record",
                rest,
            ),
        }
    }

    fn limit_reached(&mut self, limit: &'static str, range: Option<(usize, usize)>) {
        self.result.resource_limit_status = ResourceLimitStatus::Exceeded;
        let message = format!("{limit} reached");
        self.error(
            limit,
            &message,
            None,
            range,
            ParserErrorState::ResourceFailure,
            ParserRecoverability::NonRecoverable,
        );
        self.audit(
            ParserAuditKind::ResourceLimited,
            message,
            [
                ("limit", json!(limit)),
                (
                    "last_successful_sequence",
                    json!(self.result.last_successful_sequence),
                ),
                (
                    "first_unprocessed_sequence",
                    json!(self.result.first_failed_sequence),
                ),
            ],
        );
    }

    fn integrity_failure(&mut self, message: &str) {
        self.result.integrity_status = IntegrityStatus::Mismatch;
        self.error(
            "integrity_mismatch",
            message,
            None,
            None,
            ParserErrorState::IntegrityFailure,
            ParserRecoverability::NonRecoverable,
        );
        self.audit(ParserAuditKind::IntegrityMismatch, message.into(), []);
    }

    /// Report source bytes that were not parsed. Any error keeps the parse from being complete.
    fn file_error(&mut self, code: &str, message: &str, range: Option<(usize, usize)>) {
        self.error(
            code,
            message,
            None,
            range,
            ParserErrorState::FileFailure,
            ParserRecoverability::NonRecoverable,
        );
    }

    fn error(
        &mut self,
        code: &str,
        message: &str,
        record_id: Option<u64>,
        range: Option<(usize, usize)>,
        parser_state: ParserErrorState,
        recoverability: ParserRecoverability,
    ) {
        self.result.errors.push(ParserError {
            schema_version: SCHEMA_VERSION.into(),
            error_id: uuid::Uuid::now_v7().to_string(),
            parse_request_id: self.result.parse_request_id.clone(),
            source_artifact_id: self.request.artifact_id.clone(),
            error_code: code.into(),
            error_message: clip(message),
            record_id: record_id.map(Value::from),
            source_offset: range.map(|(offset, _)| offset as u64),
            source_length: range.map(|(_, length)| length as u64),
            parser_state,
            severity: if parser_state == ParserErrorState::IntegrityFailure {
                ParserSeverity::Critical
            } else {
                ParserSeverity::Error
            },
            recoverability,
            created_at: Utc::now(),
        });
    }

    fn audit<const N: usize>(
        &mut self,
        kind: ParserAuditKind,
        reason: String,
        metadata: [(&str, Value); N],
    ) {
        self.result.audit_events.push(ParserAuditEvent::new(
            &self.result.parse_request_id,
            &self.request.artifact_id,
            kind,
            &self.request.actor_id,
            reason,
            metadata,
        ));
    }

    /// Count a record that could not be normalized, and say where it is and why.
    fn fail_record(
        &mut self,
        failure: RecordFailure,
        record_id: Option<u64>,
        range: (usize, usize),
    ) -> Flow {
        self.result.failed_record_count += 1;
        self.result.record_count += 1;
        self.first_failure();
        let limited = !matches!(
            failure.code,
            "binxml_decode"
                | "corrupted_record"
                | "invalid_record_length"
                | "invalid_source_reference"
        );
        if limited {
            self.result.resource_limit_status = ResourceLimitStatus::Exceeded;
        }
        self.error(
            failure.code,
            &failure.message,
            record_id,
            Some(range),
            if limited {
                ParserErrorState::ResourceFailure
            } else {
                ParserErrorState::RecordFailure
            },
            ParserRecoverability::Recoverable,
        );
        self.audit(
            ParserAuditKind::RecordFailed,
            clip(&failure.message),
            [
                ("error_code", json!(failure.code)),
                ("parser_sequence", json!(self.sequence)),
                ("source_offset", json!(range.0)),
                ("source_length", json!(range.1)),
            ],
        );
        self.sequence += 1;
        self.position = range.0 + range.1;
        self.charge(ERROR_COST)?;
        if self.config.stop_on_record_failure {
            return Err(Stop::RecordFailure);
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Flow {
        let total = self.memory.saturating_add(bytes as u64);
        if total > self.config.limits.max_parser_memory_bytes {
            return Err(Stop::Resource("max_parser_memory_bytes"));
        }
        self.memory = total;
        Ok(())
    }

    fn check(&self) -> Flow {
        let limit = Duration::from_secs(self.config.limits.max_processing_time_seconds);
        if self.started.elapsed() > limit {
            return Err(Stop::Resource("max_processing_time_seconds"));
        }
        let cancelled = self.config.cancelled.as_ref();
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(Stop::Cancelled);
        }
        Ok(())
    }

    fn finish(mut self) -> EvtxParseResult {
        let result = &mut self.result;
        let accounted = result.errors.is_empty()
            && result.failed_record_count == 0
            && result.skipped_record_count == 0
            && result.successfully_parsed_count == result.record_count;
        result.parse_status = match self.ending {
            Some(status) => status,
            None if accounted => ParseStatus::Complete,
            None if result.successfully_parsed_count > 0 => ParseStatus::Partial,
            None => ParseStatus::Failed,
        };
        if self.config.deterministic_order {
            result.records.sort_by(compare_normalized_events);
        }
        let of_records: usize = result
            .records
            .iter()
            .map(|record| record.normalization_warnings.len())
            .sum();
        result.warning_count = (result.warnings.len() + of_records) as u64;
        result.error_count = result.errors.len() as u64;
        let (status, summary) = (
            result.parse_status.as_str(),
            [
                ("parse_status", json!(result.parse_status)),
                ("record_count", json!(result.record_count)),
                (
                    "successfully_parsed_count",
                    json!(result.successfully_parsed_count),
                ),
                ("failed_record_count", json!(result.failed_record_count)),
                ("skipped_record_count", json!(result.skipped_record_count)),
                ("warning_count", json!(result.warning_count)),
                ("error_count", json!(result.error_count)),
            ],
        );
        self.audit(
            ParserAuditKind::ParseCompleted,
            format!("parse finished as {status}"),
            summary,
        );
        self.result.completed_at = Utc::now();
        self.result
    }

    fn file(&mut self, bytes: &[u8]) -> Flow {
        self.charge(bytes.len())?;
        self.check()?;
        let Some(dirty) = self.header(bytes) else {
            return Ok(());
        };
        let declared = usize::from(u16_at(bytes, 42));
        let body = &bytes[HEADER_BLOCK_LEN..];
        let present = body.len() / CHUNK_LEN;
        if present < declared {
            self.file_error(
                "missing_chunks",
                &format!("the EVTX file declares {declared} chunks but holds {present}"),
                None,
            );
        }
        for (index, chunk) in body.chunks_exact(CHUNK_LEN).enumerate() {
            self.position = HEADER_BLOCK_LEN + index * CHUNK_LEN;
            self.check()?;
            if chunk.starts_with(CHUNK_MAGIC) {
                self.chunk(chunk, self.position, dirty, bytes.len())?;
            } else if index < declared || chunk.iter().any(|byte| *byte != 0) {
                self.file_error(
                    "unrecognized_chunk",
                    &format!("chunk slot {index} is not an EVTX chunk and was not parsed"),
                    Some((self.position, CHUNK_LEN)),
                );
            }
        }
        let trailing = body.len() % CHUNK_LEN;
        self.position = bytes.len() - trailing;
        if trailing != 0 {
            self.file_error(
                "trailing_bytes",
                "bytes after the last whole EVTX chunk were not parsed",
                Some((self.position, trailing)),
            );
        }
        self.position = bytes.len();
        Ok(())
    }

    /// Check the file header. Returns whether the file is flagged dirty, or nothing when the
    /// header is unusable and the failure has been reported.
    fn header(&mut self, bytes: &[u8]) -> Option<bool> {
        let problem = if bytes.len() < HEADER_BLOCK_LEN {
            Some(("truncated_header", "truncated EVTX header".into()))
        } else if !bytes.starts_with(EVTX_MAGIC) {
            Some(("missing_magic", "missing ElfFile magic".into()))
        } else if u16_at(bytes, 38) != 3 || u16_at(bytes, 36) > 2 {
            let (major, minor) = (u16_at(bytes, 38), u16_at(bytes, 36));
            let message = format!("unsupported EVTX version {major}.{minor}");
            Some(("unsupported_version", message))
        } else if u32_at(bytes, 32) as usize != FILE_HEADER_LEN
            || usize::from(u16_at(bytes, 40)) != HEADER_BLOCK_LEN
        {
            Some(("invalid_header_size", "invalid EVTX header size".into()))
        } else {
            None
        };
        if let Some((code, message)) = problem {
            self.file_error(code, &message, Some((0, bytes.len())));
            return None;
        }
        let dirty = u32_at(bytes, 120) & FILE_DIRTY != 0;
        if dirty {
            self.warn("the EVTX file is flagged dirty; its header counts may be stale".into());
        }
        if crc32fast::hash(&bytes[..120]) != u32_at(bytes, 124) {
            if !dirty {
                self.file_error(
                    "header_checksum",
                    "EVTX file header checksum mismatch",
                    Some((0, bytes.len())),
                );
                return None;
            }
            self.warn("EVTX file header checksum mismatch in a dirty file".into());
        }
        Some(dirty)
    }

    fn warn(&mut self, warning: String) {
        self.result.warnings.push(warning);
    }

    fn chunk(&mut self, chunk: &[u8], offset: usize, dirty: bool, size: usize) -> Flow {
        let free = u32_at(chunk, 48) as usize;
        if !(CHUNK_HEADER_LEN..=CHUNK_LEN).contains(&free) {
            self.file_error(
                "invalid_free_space",
                "a chunk has an invalid free-space offset and was not parsed",
                Some((offset, CHUNK_LEN)),
            );
            return Ok(());
        }
        if !checksums_match(chunk, free) {
            if !dirty {
                self.file_error(
                    "chunk_checksum",
                    "a chunk does not match its checksum and was not parsed",
                    Some((offset, CHUNK_LEN)),
                );
                return Ok(());
            }
            self.warn(format!("checksum mismatch in chunk at offset {offset}"));
        }
        let slack = chunk[free..].iter().filter(|byte| **byte != 0).count();
        if slack != 0 {
            self.warn(format!(
                "unused space in the chunk at offset {offset} holds {slack} non-zero bytes that were not parsed"
            ));
        }

        let mut at = CHUNK_HEADER_LEN;
        while at < free {
            self.position = offset + at;
            self.check()?;
            if self.result.record_count >= self.config.limits.max_record_count {
                return Err(Stop::Resource("max_record_count"));
            }
            let record = &chunk[at..free];
            let framed = record.len() >= RECORD_MIN_LEN && record.starts_with(RECORD_MAGIC);
            let length = if framed {
                u32_at(record, 4) as usize
            } else {
                0
            };
            if !(RECORD_MIN_LEN..=record.len()).contains(&length)
                || u32_at(record, length - 4) as usize != length
            {
                // Without a length the next record cannot be found, so this failure covers the
                // rest of the chunk.
                let (code, message) = if framed {
                    ("invalid_record_length", "a record has an invalid length")
                } else {
                    ("corrupted_record", "a record header is corrupted")
                };
                let failure = RecordFailure {
                    code,
                    message: format!("{message}; the rest of its chunk was not parsed"),
                };
                let id = framed.then(|| u64_at(record, 8));
                return self.fail_record(failure, id, (offset + at, record.len()));
            }
            self.record(chunk, at, length, offset + at, size)?;
            at += length;
        }
        Ok(())
    }

    fn record(
        &mut self,
        chunk: &[u8],
        at: usize,
        length: usize,
        offset: usize,
        size: usize,
    ) -> Flow {
        let event = match self.normalize(chunk, at, length, offset, size) {
            Ok(event) => event,
            Err(failure) => {
                let id = u64_at(chunk, at + 8);
                return self.fail_record(failure, Some(id), (offset, length));
            }
        };
        if self.result.successfully_parsed_count >= self.config.limits.max_output_record_count {
            if self.result.skipped_record_count == 0 {
                self.first_failure();
                self.ending = Some(ParseStatus::ResourceLimited);
                self.limit_reached("max_output_record_count", self.rest(size));
            }
            self.result.skipped_record_count += 1;
        } else {
            self.charge(cost(&event))?;
            self.result.last_successful_sequence = Some(self.sequence);
            self.result.successfully_parsed_count += 1;
            self.result.records.push(event);
        }
        self.result.record_count += 1;
        self.sequence += 1;
        self.position = offset + length;
        Ok(())
    }

    fn normalize(
        &self,
        chunk: &[u8],
        at: usize,
        length: usize,
        offset: usize,
        size: usize,
    ) -> Result<NormalizedEvent, RecordFailure> {
        let raw = &chunk[at..at + length];
        let header_id = u64_at(raw, 8);
        let written = u64_at(raw, 16);
        let limits = ValueLimits {
            event_data: to_usize(self.config.limits.max_event_data_size),
            message: to_usize(self.config.limits.max_rendered_message_size),
        };
        // Name and template offsets are relative to the chunk, so the decoder needs all of it.
        let decoded = decode_event(chunk, at + RECORD_HEADER_LEN, at + length - 4, limits)
            .map_err(|err| RecordFailure {
                code: match err {
                    EVENT_DATA_LIMIT => "max_event_data_size",
                    MESSAGE_LIMIT => "max_rendered_message_size",
                    FIELD_COUNT_LIMIT => "event_data_field_count",
                    _ => "binxml_decode",
                },
                message: format!("record {header_id}: {err}"),
            })?;
        let system = decoded.system;
        let mut warnings: Vec<String> = decoded.warnings.iter().map(|w| (*w).into()).collect();

        let (filetime, source_quality) = match decoded.system_time {
            Some(ticks) => (ticks, TimestampQuality::Exact),
            None => (written, TimestampQuality::Inferred),
        };
        let time_created = filetime_to_rfc3339(filetime);
        let timestamp_quality = if time_created.is_some() {
            source_quality
        } else if filetime == 0 {
            TimestampQuality::Unknown
        } else {
            TimestampQuality::Invalid
        };
        match timestamp_quality {
            TimestampQuality::Inferred => warnings.push(
                "the event has no SystemTime; time_created is when the record was written".into(),
            ),
            TimestampQuality::Invalid => warnings.push("the event timestamp is invalid".into()),
            _ => {}
        }
        let record_id = system.record_id.unwrap_or_else(|| {
            warnings
                .push("the event has no EventRecordID; record_id is from the record header".into());
            header_id.to_string()
        });
        if record_id != header_id.to_string() {
            warnings.push(format!(
                "EventRecordID differs from the record header, which has {header_id}"
            ));
        }
        for (name, value) in [("channel", &system.channel), ("event_id", &system.event_id)] {
            if value.is_none() {
                warnings.push(format!("the event has no {name}"));
            }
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

        let mut event_data = entries(decoded.event_data);
        if !self.config.include_event_data && !event_data.is_empty() {
            warnings.push("event_data present but omitted by configuration".into());
            event_data.clear();
        }
        let mut rendered_message = decoded.rendered_message;
        if !self.config.include_rendered_message && rendered_message.is_some() {
            warnings.push("rendered_message present but omitted by configuration".into());
            rendered_message = None;
        }

        let hash = raw_record_hash(raw);
        let artifact_id = &self.request.artifact_id;
        let source_reference = SourceReference::exact_offset(
            artifact_id,
            &self.result.source_sha256,
            system.channel.clone(),
            Some(record_id.clone()),
            offset as u64,
            length as u64,
            Some(hash.clone()),
            PARSER_VERSION,
            NORMALIZATION_VERSION,
            self.sequence,
        );
        let event = NormalizedEvent {
            normalized_event_id: normalized_event_id(
                artifact_id,
                PARSER_VERSION,
                NORMALIZATION_VERSION,
                &self.fingerprint,
                system.channel.as_deref(),
                Some(&record_id),
                Some(offset as u64),
                self.sequence,
                Some(&hash),
            ),
            source_artifact_id: artifact_id.clone(),
            source_sha256: self.result.source_sha256.clone(),
            schema_version: SCHEMA_VERSION.into(),
            channel: system.channel,
            provider_name: system.provider,
            provider_guid: system.provider_guid,
            event_id: system.event_id.as_deref().map(number_or_text),
            event_version,
            level,
            task,
            opcode,
            keywords: system.keywords,
            record_id: Some(number_or_text(&record_id)),
            source_offset: source_reference.source_offset,
            source_length: source_reference.source_length,
            offset_status: source_reference.offset_status,
            offset_unavailable_reason: None,
            time_created,
            time_created_filetime: Some(filetime),
            record_written_filetime: Some(written),
            timestamp_quality,
            computer: system.computer,
            user_identifier: system.user_identifier,
            process_id,
            thread_id,
            activity_id: system.activity_id,
            related_activity_id: system.related_activity_id,
            event_data,
            other_fields: entries(decoded.other_fields),
            rendered_message,
            raw_record_reference: source_reference.raw_record_reference_string(),
            raw_record_hash: Some(hash),
            parser_name: PARSER_NAME.into(),
            parser_version: PARSER_VERSION.into(),
            normalization_version: NORMALIZATION_VERSION.into(),
            source_order: self.sequence,
            parser_sequence: self.sequence,
            source_reference,
            normalization_warnings: warnings,
            created_at: Utc::now(),
        };
        validate_normalized_event(&event, system.event_id.as_deref(), Some(size as u64)).map_err(
            |err| RecordFailure {
                code: "invalid_source_reference",
                message: format!("record {header_id}: {err}"),
            },
        )?;
        Ok(event)
    }
}

fn checksums_match(chunk: &[u8], free: usize) -> bool {
    if u32_at(chunk, 120) & CHUNK_NO_CRC != 0 {
        return true;
    }
    let mut header = crc32fast::Hasher::new();
    header.update(&chunk[..120]);
    header.update(&chunk[128..CHUNK_HEADER_LEN]);
    header.finalize() == u32_at(chunk, 124)
        && crc32fast::hash(&chunk[CHUNK_HEADER_LEN..free]) == u32_at(chunk, 52)
}

fn entries(fields: Vec<EventDataField>) -> Vec<EventDataEntry> {
    fields
        .into_iter()
        .map(|field| EventDataEntry {
            unavailable: field.value.is_none(),
            name: field.name,
            value: field.value,
            encoding: match field.encoding {
                EventDataEncoding::Utf16 => EventDataEncodingLabel::Utf16,
                EventDataEncoding::TypedString => EventDataEncodingLabel::TypedString,
                EventDataEncoding::Hex => EventDataEncodingLabel::Hex,
                EventDataEncoding::NullValue => EventDataEncodingLabel::NullValue,
                EventDataEncoding::Unsupported => EventDataEncodingLabel::Unsupported,
            },
        })
        .collect()
}

fn number_or_text(text: &str) -> Value {
    // "007" is not the number 7, so only a number's own spelling becomes one.
    match text.parse::<u64>() {
        Ok(number) if number.to_string() == text => number.into(),
        _ => text.into(),
    }
}

/// Approximate memory held by one normalized event.
fn cost(event: &NormalizedEvent) -> usize {
    let entry = |field: &EventDataEntry| {
        size_of::<EventDataEntry>()
            + field.name.as_ref().map_or(0, String::len)
            + field.value.as_ref().map_or(0, String::len)
    };
    size_of::<NormalizedEvent>()
        // Identifiers, hashes, versions and the reference string.
        + 1_024
        + event.event_data.iter().map(entry).sum::<usize>()
        + event.other_fields.iter().map(entry).sum::<usize>()
        + event.rendered_message.as_ref().map_or(0, String::len)
}

fn to_usize(limit: u64) -> usize {
    usize::try_from(limit).unwrap_or(usize::MAX)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parser_defect_is_reported_and_keeps_earlier_records() {
        let request = ParseRequest {
            artifact_id: "art".into(),
            source_artifact_reference: "synthetic".into(),
            declared_sha256: None,
            case_id: "CASE".into(),
            actor_id: "actor".into(),
            approval_id: None,
        };
        let config = ParseConfig::default();
        let mut run = Run::new(&request, &"a".repeat(64), &config, "id");
        run.contain(100, |run| {
            run.result.record_count = 1;
            run.result.successfully_parsed_count = 1;
            run.sequence = 1;
            run.position = 40;
            panic!("synthetic parser defect");
        });
        let result = run.finish();
        assert_eq!(result.parse_status, ParseStatus::Partial);
        assert_eq!(result.successfully_parsed_count, 1);
        assert_eq!(result.first_failed_sequence, Some(1));
        let error = &result.errors[0];
        assert_eq!(error.error_code, "parser_defect");
        assert_eq!(
            (error.source_offset, error.source_length),
            (Some(40), Some(60))
        );
        assert!(!error.error_message.contains("synthetic"));
    }
}
