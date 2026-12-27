//! Authorized, bounded export of normalized events. Original evidence is never touched.

use chrono::Utc;
use hideeyesaw_domain::sort_value;
use hideeyesaw_policy::{Action, AuthError, Caller};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use thiserror::Error;

use super::audit::{ParserAuditEvent, ParserAuditKind};
use super::identity::SCHEMA_VERSION;
use super::ordering::{compare_normalized_events, ORDERING_VERSION};
use super::session::Normalizer;
use super::source::validate_normalized_event;
use super::types::{
    EvtxParseResult, NormalizedEvent, ParserError, ParserErrorState, ParserRecoverability,
    ParserSeverity,
};
use crate::error::clip;
use crate::formats::csv::{is_formula_like, neutralize_for_export};

/// Export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// One JSON object holding export metadata and an array of events.
    JsonArray,
    /// JSON Lines: export metadata, then one event per line.
    JsonLines,
    /// Structured parse summary.
    ParseSummary,
    /// Structured error export.
    Errors,
    /// CSV of tabular fields.
    Csv,
}

impl ExportFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::JsonArray => "json_array",
            Self::JsonLines => "json_lines",
            Self::ParseSummary => "parse_summary",
            Self::Errors => "errors",
            Self::Csv => "csv",
        }
    }

    const fn extension(self) -> &'static str {
        match self {
            Self::JsonLines => "jsonl",
            Self::Csv => "csv",
            _ => "json",
        }
    }
}

/// Export request for protected normalized evidence.
///
/// An approval covers exactly the request it was given for. The case comes from the parse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRequest {
    /// Actor id.
    pub actor_id: String,
    /// Optional approval id (required for EvidenceExport under baseline roles).
    pub approval_id: Option<String>,
    /// Who or what the export is for. A label for the approver and the audit trail, not a path.
    pub destination: String,
    /// Format.
    pub format: ExportFormat,
    /// Neutralize formula-like CSV values in the export layer only.
    pub neutralize_csv_formulas: bool,
    /// Explicit truncation configuration; when None, values are never truncated.
    pub max_csv_field_chars: Option<usize>,
}

/// What was exported, and where.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReceipt {
    /// Export id.
    pub export_id: String,
    /// Format exported.
    pub format: ExportFormat,
    /// File in the workspace's export directory, when the export was written to one.
    pub path: Option<PathBuf>,
    /// SHA-256 of the exported bytes.
    pub sha256: String,
    /// Byte length.
    pub byte_length: u64,
    /// Events, errors or summaries exported.
    pub exported_count: u64,
    /// CSV values shortened under `max_csv_field_chars`.
    pub truncated_field_count: u64,
    /// Audit event, also in the parse's custody chain.
    pub audit_event: ParserAuditEvent,
    /// Completion timestamp.
    pub completed_at: chrono::DateTime<Utc>,
}

/// Export failures.
#[derive(Debug, Error)]
pub enum ExportError {
    /// Authorization denied.
    #[error(transparent)]
    Unauthorized(#[from] AuthError),
    /// Invalid request.
    #[error("invalid export request: {0}")]
    InvalidRequest(String),
    /// The export started and could not be completed.
    #[error("export failed: {}", .0.error_message)]
    Failed(Box<ParserError>),
    /// The export could not be recorded, so it was not released.
    #[error("export could not be recorded: {0}")]
    Custody(String),
}

/// Stable CSV column order (minimum required columns plus identifiers).
pub const CSV_COLUMNS: &[&str] = &[
    "normalized_event_id",
    "source_artifact_id",
    "channel",
    "provider_name",
    "event_id",
    "record_id",
    "source_offset",
    "source_length",
    "offset_status",
    "time_created",
    "timestamp_quality",
    "level",
    "task",
    "opcode",
    "process_id",
    "thread_id",
    "activity_id",
    "related_activity_id",
    "rendered_message",
    "raw_record_hash",
    "parser_version",
    "normalization_version",
];

/// Counts gathered while rendering.
#[derive(Default)]
struct Rendered {
    count: u64,
    truncated: u64,
}

/// Why rendering stopped.
enum Fault {
    Malformed(String),
    Write(io::Error),
}

impl From<io::Error> for Fault {
    fn from(err: io::Error) -> Self {
        Self::Write(err)
    }
}

impl From<serde_json::Error> for Fault {
    fn from(err: serde_json::Error) -> Self {
        Self::Write(err.into())
    }
}

impl From<csv::Error> for Fault {
    fn from(err: csv::Error) -> Self {
        Self::Write(err.into())
    }
}

/// Counts and hashes what passes through, and refuses to go over the limit.
struct Bounded<'a> {
    inner: &'a mut dyn Write,
    hasher: Sha256,
    written: u64,
    max: u64,
    over: bool,
}

impl Write for Bounded<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.written.saturating_add(bytes.len() as u64) > self.max {
            self.over = true;
            return Err(io::Error::other("export size limit"));
        }
        let written = self.inner.write(bytes)?;
        self.hasher.update(&bytes[..written]);
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Normalizer<'_> {
    /// Export to a new file in the workspace's export directory.
    ///
    /// The file gets its final name only once it is complete and recorded.
    ///
    /// # Errors
    /// Returns [`ExportError`]; no file is left behind.
    pub fn export(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
    ) -> Result<ExportReceipt, ExportError> {
        self.authorize_export(parse, request)?;
        let id = uuid::Uuid::now_v7().to_string();
        let path = self
            .exports
            .join(format!("{id}.{}", request.format.extension()));
        let partial = path.with_extension("partial");
        let opened = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial);
        let mut file = match opened {
            Ok(file) => file,
            Err(err) => return Err(self.failed(parse, request, &id, &write_failure(&err))),
        };
        let receipt = self
            .render(parse, request, &id, &mut file, Some(path.clone()))
            .and_then(|rendered| {
                file.sync_all()
                    .map_err(|err| self.failed(parse, request, &id, &write_failure(&err)))?;
                self.record(parse, &rendered.audit_event)?;
                fs::rename(&partial, &path)
                    .map_err(|err| self.failed(parse, request, &id, &write_failure(&err)))?;
                Ok(rendered)
            });
        if receipt.is_err() {
            // The export error matters more than a leftover that is never named as an export.
            let _ = fs::remove_file(&partial);
        }
        receipt
    }

    /// Export to a writer. After an error, whatever the writer received is not an export.
    ///
    /// # Errors
    /// Returns [`ExportError`].
    pub fn export_to(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
        out: &mut dyn Write,
    ) -> Result<ExportReceipt, ExportError> {
        self.authorize_export(parse, request)?;
        let id = uuid::Uuid::now_v7().to_string();
        let receipt = self.render(parse, request, &id, out, None)?;
        self.record(parse, &receipt.audit_event)?;
        Ok(receipt)
    }

    fn authorize_export(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
    ) -> Result<(), ExportError> {
        if request.actor_id.trim().is_empty() {
            return Err(ExportError::InvalidRequest("actor_id required".into()));
        }
        // The id names a file, and the custody record decides which case the parse belongs to.
        if uuid::Uuid::parse_str(&parse.parse_request_id).is_err() {
            return Err(ExportError::InvalidRequest(
                "parse_request_id is not an identifier".into(),
            ));
        }
        let (case_id, artifact_id) = self
            .recorded_parse(&parse.parse_request_id)
            .map_err(ExportError::InvalidRequest)?;
        if (&case_id, &artifact_id) != (&clip(&parse.case_id), &clip(&parse.source_artifact_id)) {
            return Err(ExportError::InvalidRequest(
                "the parse result does not match its custody record".into(),
            ));
        }
        let caller = Caller {
            actor_id: request.actor_id.clone(),
            approval_id: request.approval_id.clone(),
        };
        let described = json!({
            "action": "evtx.export",
            "artifact_id": parse.source_artifact_id,
            "parse_request_id": parse.parse_request_id,
            "destination": request.destination,
            "format": request.format,
            "neutralize_csv_formulas": request.neutralize_csv_formulas,
            "max_csv_field_chars": request.max_csv_field_chars,
        });
        let allowed = self.authorize(
            &caller,
            Action::EvidenceExport,
            &parse.source_artifact_id,
            &parse.case_id,
            &described,
            "evtx.export",
        );
        if let Err(err) = allowed {
            let event = export_event(
                parse,
                request,
                ParserAuditKind::ExportDenied,
                "export was not authorized",
                [],
            );
            self.record(parse, &event)?;
            return Err(err.into());
        }
        Ok(())
    }

    fn record(&self, parse: &EvtxParseResult, event: &ParserAuditEvent) -> Result<(), ExportError> {
        self.record_export(event, &parse.case_id)
            .map_err(ExportError::Custody)
    }

    /// Record a failed export and describe it to the caller.
    fn failed(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
        export_id: &str,
        (code, message): &(&'static str, String),
    ) -> ExportError {
        let event = export_event(
            parse,
            request,
            ParserAuditKind::ExportFailed,
            message,
            [("error_code", json!(code)), ("export_id", json!(export_id))],
        );
        if let Err(err) = self.record(parse, &event) {
            return err;
        }
        ExportError::Failed(Box::new(ParserError {
            schema_version: SCHEMA_VERSION.into(),
            error_id: uuid::Uuid::now_v7().to_string(),
            parse_request_id: parse.parse_request_id.clone(),
            source_artifact_id: parse.source_artifact_id.clone(),
            error_code: (*code).into(),
            error_message: clip(message),
            record_id: None,
            source_offset: None,
            source_length: None,
            parser_state: ParserErrorState::ExportFailure,
            severity: ParserSeverity::Error,
            recoverability: ParserRecoverability::Recoverable,
            created_at: Utc::now(),
        }))
    }

    fn render(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
        export_id: &str,
        out: &mut dyn Write,
        path: Option<PathBuf>,
    ) -> Result<ExportReceipt, ExportError> {
        let mut bounded = Bounded {
            inner: out,
            hasher: Sha256::new(),
            written: 0,
            max: parse.active_limits.max_export_size_bytes,
            over: false,
        };
        let rendered = write_export(parse, request, &mut bounded)
            .and_then(|done| Ok((done, bounded.flush()?)));
        let rendered = match rendered {
            Ok((done, ())) => done,
            Err(fault) => {
                let failure = match fault {
                    _ if bounded.over => (
                        "max_export_size_bytes",
                        "the export is larger than max_export_size_bytes".into(),
                    ),
                    Fault::Malformed(message) => ("malformed_output", message),
                    Fault::Write(err) => write_failure(&err),
                };
                return Err(self.failed(parse, request, export_id, &failure));
            }
        };
        let sha256 = hex::encode(bounded.hasher.finalize());
        let audit_event = export_event(
            parse,
            request,
            ParserAuditKind::ExportCompleted,
            "normalized evidence exported",
            [
                ("export_id", json!(export_id)),
                ("sha256", json!(sha256)),
                ("byte_length", json!(bounded.written)),
                ("exported_count", json!(rendered.count)),
                ("truncated_field_count", json!(rendered.truncated)),
                ("max_csv_field_chars", json!(request.max_csv_field_chars)),
            ],
        );
        Ok(ExportReceipt {
            export_id: export_id.into(),
            format: request.format,
            path,
            sha256,
            byte_length: bounded.written,
            exported_count: rendered.count,
            truncated_field_count: rendered.truncated,
            audit_event,
            completed_at: Utc::now(),
        })
    }
}

/// Describe a write error by kind; its text may name a path.
fn write_failure(err: &io::Error) -> (&'static str, String) {
    (
        "export_write_failed",
        format!("the export could not be written: {}", err.kind()),
    )
}

fn export_event<const N: usize>(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    kind: ParserAuditKind,
    reason: &str,
    metadata: [(&str, Value); N],
) -> ParserAuditEvent {
    let mut event = ParserAuditEvent::new(
        &parse.parse_request_id,
        &parse.source_artifact_id,
        kind,
        &request.actor_id,
        reason,
        metadata,
    );
    event
        .metadata
        .insert("format".into(), json!(request.format));
    event
        .metadata
        .insert("destination".into(), json!(clip(&request.destination)));
    event
}

fn write_export(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    out: &mut Bounded<'_>,
) -> Result<Rendered, Fault> {
    let metadata = metadata(parse, request.format);
    // A malformed event must not hide the summary or the errors, so only formats that hold
    // events depend on them.
    let events = match request.format {
        ExportFormat::ParseSummary | ExportFormat::Errors => Vec::new(),
        _ => checked_events(parse)?,
    };
    let mut rendered = Rendered {
        count: events.len() as u64,
        truncated: 0,
    };
    match request.format {
        ExportFormat::JsonArray => {
            out.write_all(b"{\"events\":[")?;
            for (index, event) in events.iter().enumerate() {
                if index > 0 {
                    out.write_all(b",")?;
                }
                write_json(out, event)?;
            }
            out.write_all(b"],\"export\":")?;
            write_json(out, &metadata)?;
            out.write_all(b"}\n")?;
        }
        ExportFormat::JsonLines => {
            write_json(out, &json!({ "export": metadata }))?;
            out.write_all(b"\n")?;
            for event in events {
                write_json(out, event)?;
                out.write_all(b"\n")?;
            }
        }
        ExportFormat::ParseSummary => {
            let document = json!({ "export": metadata, "summary": summary(parse) });
            write_json(out, &document)?;
            out.write_all(b"\n")?;
            rendered.count = 1;
        }
        ExportFormat::Errors => {
            out.write_all(b"{\"errors\":[")?;
            for (index, error) in parse.errors.iter().enumerate() {
                if index > 0 {
                    out.write_all(b",")?;
                }
                write_json(out, error)?;
            }
            out.write_all(b"],\"export\":")?;
            write_json(out, &metadata)?;
            out.write_all(b"}\n")?;
            rendered.count = parse.errors.len() as u64;
        }
        ExportFormat::Csv => {
            let mut writer = csv::Writer::from_writer(out);
            writer.write_record(CSV_COLUMNS)?;
            for event in events {
                let fields = serde_json::to_value(event)?;
                for column in CSV_COLUMNS {
                    let value = csv_value(&fields[*column], request, &mut rendered.truncated);
                    writer.write_field(value)?;
                }
                writer.write_record(None::<&[u8]>)?;
            }
            writer.flush()?;
        }
    }
    Ok(rendered)
}

/// Every event in export order, or the reason one of them must not be exported.
fn checked_events(parse: &EvtxParseResult) -> Result<Vec<&NormalizedEvent>, Fault> {
    let mut events: Vec<&NormalizedEvent> = parse.records.iter().collect();
    events.sort_by(|a, b| compare_normalized_events(a, b));
    for event in &events {
        validate_normalized_event(event, None, None)
            .map_err(|err| Fault::Malformed(format!("an event is malformed: {err}")))?;
        if event.source_artifact_id != parse.source_artifact_id
            || event.source_sha256 != parse.source_sha256
        {
            return Err(Fault::Malformed(
                "an event belongs to a different source artifact".into(),
            ));
        }
    }
    Ok(events)
}

fn metadata(parse: &EvtxParseResult, format: ExportFormat) -> Value {
    json!({
        "schema_version": SCHEMA_VERSION,
        "export_format": format.as_str(),
        "ordering_version": ORDERING_VERSION,
        "parse_request_id": parse.parse_request_id,
        "source_artifact_id": parse.source_artifact_id,
        "source_sha256": parse.source_sha256,
        "parse_status": parse.parse_status,
        "parser_version": parse.parser_version,
        "normalization_version": parse.normalization_version,
        "counts": {
            "record_count": parse.record_count,
            "successfully_parsed_count": parse.successfully_parsed_count,
            "failed_record_count": parse.failed_record_count,
            "skipped_record_count": parse.skipped_record_count,
            // Whole artifacts are quarantined, never single records; see parse_status.
            "quarantined_record_count": 0,
            "warning_count": parse.warning_count,
            "error_count": parse.error_count,
        },
    })
}

/// The parse result without its records and audit events, as `evtx-parse-result` defines it.
fn summary(parse: &EvtxParseResult) -> Value {
    json!({
        "schema_version": parse.schema_version,
        "parse_request_id": parse.parse_request_id,
        "case_id": parse.case_id,
        "source_artifact_id": parse.source_artifact_id,
        "source_sha256": parse.source_sha256,
        "parser_name": parse.parser_name,
        "parser_version": parse.parser_version,
        "normalization_version": parse.normalization_version,
        "parse_status": parse.parse_status,
        "record_count": parse.record_count,
        "successfully_parsed_count": parse.successfully_parsed_count,
        "failed_record_count": parse.failed_record_count,
        "skipped_record_count": parse.skipped_record_count,
        "warning_count": parse.warning_count,
        "error_count": parse.error_count,
        "resource_limit_status": parse.resource_limit_status,
        "integrity_status": parse.integrity_status,
        "active_limits": parse.active_limits,
        "last_successful_sequence": parse.last_successful_sequence,
        "first_failed_sequence": parse.first_failed_sequence,
        "warnings": parse.warnings,
        "errors": parse.errors,
        "completed_at": parse.completed_at,
    })
}

fn write_json(out: &mut Bounded<'_>, value: &impl Serialize) -> Result<(), Fault> {
    let sorted = sort_value(serde_json::to_value(value)?);
    Ok(serde_json::to_writer(out, &sorted)?)
}

fn csv_value(value: &Value, request: &ExportRequest, truncated: &mut u64) -> String {
    let mut text = match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if let Some(max) = request.max_csv_field_chars {
        if let Some((end, _)) = text.char_indices().nth(max) {
            text.truncate(end);
            *truncated += 1;
        }
    }
    if request.neutralize_csv_formulas && is_formula_like(&text) {
        text = neutralize_for_export(&text);
    }
    text
}
