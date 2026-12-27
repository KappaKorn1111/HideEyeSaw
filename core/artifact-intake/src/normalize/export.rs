//! Authorized JSON / JSON Lines / CSV export of normalized EVTX events.

use chrono::Utc;
use hideeyesaw_domain::sort_value;
use hideeyesaw_policy::{
    content_scope, Action, AuthorizationServices, Caller, EnforcementPoint, ResourceAttributes,
    ResourceType,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::error::clip;
use crate::formats::csv::{is_formula_like, neutralize_for_export};
use crate::normalize::audit::{ParserAuditEvent, ParserAuditKind};
use crate::normalize::identity::{NORMALIZATION_VERSION, PARSER_VERSION, SCHEMA_VERSION};
use crate::normalize::ordering::{sort_normalized_events, ORDERING_VERSION};
use crate::normalize::types::{EvtxParseResult, NormalizedEvent, ParserError};

/// Export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// JSON array of events.
    JsonArray,
    /// JSON Lines (one event per line).
    JsonLines,
    /// Structured parse summary.
    ParseSummary,
    /// Structured error export.
    Errors,
    /// CSV of tabular fields.
    Csv,
}

/// Export request for protected normalized evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRequest {
    /// Case id.
    pub case_id: String,
    /// Actor id.
    pub actor_id: String,
    /// Optional approval id (required for EvidenceExport under baseline roles).
    pub approval_id: Option<String>,
    /// Destination label for audit (not a filesystem write by this module).
    pub destination: String,
    /// Format.
    pub format: ExportFormat,
    /// Neutralize formula-like CSV values in the export layer only.
    pub neutralize_csv_formulas: bool,
    /// Explicit truncation configuration; when None, values are never truncated.
    pub max_csv_field_chars: Option<usize>,
}

/// Export result bytes plus audit metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResult {
    /// Format exported.
    pub format: ExportFormat,
    /// UTF-8 payload.
    pub body: String,
    /// Byte length.
    pub byte_length: u64,
    /// Record / row count exported.
    pub exported_count: u64,
    /// Schema version embedded in the export.
    pub schema_version: String,
    /// Ordering version used.
    pub ordering_version: String,
    /// Audit event for the export.
    pub audit_event: ParserAuditEvent,
    /// Completion timestamp.
    pub completed_at: chrono::DateTime<Utc>,
}

/// Export failures.
#[derive(Debug, Error)]
pub enum ExportError {
    /// Authorization denied.
    #[error(transparent)]
    Unauthorized(#[from] hideeyesaw_policy::AuthError),
    /// Export exceeds configured size.
    #[error("export exceeds max_export_size_bytes")]
    ExportTooLarge,
    /// Serialization failure.
    #[error("export serialization failed: {0}")]
    Serialization(String),
    /// Invalid request.
    #[error("invalid export request: {0}")]
    InvalidRequest(String),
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

/// Authorize and export normalized records without mutating original evidence.
///
/// # Errors
/// Returns [`ExportError`] on authorization, size, or serialization failure.
pub fn export_json_array(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
) -> Result<ExportResult, ExportError> {
    export(parse, request, authorization, ExportFormat::JsonArray)
}

/// JSON Lines export.
///
/// # Errors
/// Returns [`ExportError`] on authorization, size, or serialization failure.
pub fn export_json_lines(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
) -> Result<ExportResult, ExportError> {
    export(parse, request, authorization, ExportFormat::JsonLines)
}

/// CSV export.
///
/// # Errors
/// Returns [`ExportError`] on authorization, size, or serialization failure.
pub fn export_csv(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
) -> Result<ExportResult, ExportError> {
    export(parse, request, authorization, ExportFormat::Csv)
}

/// Structured parse-summary export.
///
/// # Errors
/// Returns [`ExportError`] on authorization, size, or serialization failure.
pub fn export_parse_summary(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
) -> Result<ExportResult, ExportError> {
    export(parse, request, authorization, ExportFormat::ParseSummary)
}

fn export(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
    format: ExportFormat,
) -> Result<ExportResult, ExportError> {
    if request.case_id.trim().is_empty() || request.actor_id.trim().is_empty() {
        return Err(ExportError::InvalidRequest(
            "case_id and actor_id are required".into(),
        ));
    }
    authorize_export(parse, request, authorization)?;

    // Export order must match the declared deterministic ordering contract.
    let events = sort_normalized_events(parse.records.clone());

    let body = match format {
        ExportFormat::JsonArray => {
            let rows: Vec<Value> = events.iter().map(event_export_object).collect();
            let doc = json!({
                "schema_version": SCHEMA_VERSION,
                "export_format": "json_array",
                "ordering_version": ORDERING_VERSION,
                "parse_request_id": parse.parse_request_id,
                "source_artifact_id": parse.source_artifact_id,
                "source_sha256": parse.source_sha256,
                "parse_status": parse.parse_status.as_str(),
                "parser_version": PARSER_VERSION,
                "normalization_version": NORMALIZATION_VERSION,
                "counts": counts(parse),
                "events": rows,
            });
            canonical_json(&doc)?
        }
        ExportFormat::JsonLines => {
            let mut lines = Vec::with_capacity(events.len() + 1);
            let meta = json!({
                "schema_version": SCHEMA_VERSION,
                "export_format": "json_lines",
                "ordering_version": ORDERING_VERSION,
                "parse_request_id": parse.parse_request_id,
                "source_artifact_id": parse.source_artifact_id,
                "source_sha256": parse.source_sha256,
                "parse_status": parse.parse_status.as_str(),
                "parser_version": PARSER_VERSION,
                "normalization_version": NORMALIZATION_VERSION,
                "counts": counts(parse),
            });
            lines.push(canonical_json(&meta)?);
            for event in &events {
                lines.push(canonical_json(&event_export_object(event))?);
            }
            lines.join("\n")
        }
        ExportFormat::ParseSummary => {
            let doc = json!({
                "schema_version": SCHEMA_VERSION,
                "export_format": "parse_summary",
                "parse_request_id": parse.parse_request_id,
                "source_artifact_id": parse.source_artifact_id,
                "source_sha256": parse.source_sha256,
                "parser_name": parse.parser_name,
                "parser_version": parse.parser_version,
                "normalization_version": parse.normalization_version,
                "parse_status": parse.parse_status.as_str(),
                "counts": counts(parse),
                "resource_limit_status": parse.resource_limit_status,
                "integrity_status": parse.integrity_status,
                "active_limits": parse.active_limits,
                "last_successful_sequence": parse.last_successful_sequence,
                "first_failed_sequence": parse.first_failed_sequence,
                "warnings": parse.warnings,
                "completed_at": parse.completed_at,
            });
            canonical_json(&doc)?
        }
        ExportFormat::Errors => {
            let errors: Vec<Value> = parse.errors.iter().map(error_export_object).collect();
            let doc = json!({
                "schema_version": SCHEMA_VERSION,
                "export_format": "errors",
                "parse_request_id": parse.parse_request_id,
                "source_artifact_id": parse.source_artifact_id,
                "parse_status": parse.parse_status.as_str(),
                "error_count": parse.errors.len(),
                "errors": errors,
            });
            canonical_json(&doc)?
        }
        ExportFormat::Csv => render_csv(&events, request)?,
    };

    let max = parse.active_limits.max_export_size_bytes;
    if body.len() as u64 > max {
        return Err(ExportError::ExportTooLarge);
    }

    let exported_count = match format {
        ExportFormat::JsonArray | ExportFormat::JsonLines | ExportFormat::Csv => {
            events.len() as u64
        }
        ExportFormat::ParseSummary => 1,
        ExportFormat::Errors => parse.errors.len() as u64,
    };

    let audit_event = ParserAuditEvent::new(
        &parse.parse_request_id,
        &parse.source_artifact_id,
        ParserAuditKind::ExportCompleted,
        &request.actor_id,
        format!("exported {} as {:?}", exported_count, format),
        Map::from_iter([
            ("destination".into(), json!(clip(&request.destination))),
            ("format".into(), json!(format)),
            ("byte_length".into(), json!(body.len())),
        ]),
    );

    Ok(ExportResult {
        format,
        byte_length: body.len() as u64,
        body,
        exported_count,
        schema_version: SCHEMA_VERSION.into(),
        ordering_version: ORDERING_VERSION.into(),
        audit_event,
        completed_at: Utc::now(),
    })
}

fn authorize_export(
    parse: &EvtxParseResult,
    request: &ExportRequest,
    authorization: &AuthorizationServices,
) -> Result<(), ExportError> {
    let caller = match &request.approval_id {
        Some(id) => Caller::with_approval(&request.actor_id, id),
        None => Caller::from(request.actor_id.as_str()),
    };
    let resource = ResourceAttributes::new(
        ResourceType::Evidence,
        parse.source_artifact_id.clone(),
        "normalized",
        chrono::DateTime::UNIX_EPOCH,
    )
    .in_case(&request.case_id);
    let described = json!({
        "action": "evtx.export",
        "artifact_id": parse.source_artifact_id,
        "destination": request.destination,
        "format": request.format,
    });
    authorization.authorize(
        &caller,
        Action::EvidenceExport,
        resource,
        &[content_scope(&described)?],
        "evtx.export",
        EnforcementPoint::Intake,
    )?;
    Ok(())
}

fn counts(parse: &EvtxParseResult) -> Value {
    json!({
        "record_count": parse.record_count,
        "successfully_parsed_count": parse.successfully_parsed_count,
        "failed_record_count": parse.failed_record_count,
        "skipped_record_count": parse.skipped_record_count,
        "warning_count": parse.warning_count,
        "error_count": parse.error_count,
        "quarantined_record_count": 0
    })
}

fn event_export_object(event: &NormalizedEvent) -> Value {
    // Explicit nulls; deterministic key order via sort_value at serialize time.
    json!({
        "normalized_event_id": event.normalized_event_id,
        "source_artifact_id": event.source_artifact_id,
        "source_sha256": event.source_reference.source_sha256,
        "channel": event.channel,
        "provider_name": event.provider_name,
        "event_id": event.event_id,
        "record_id": event.record_id,
        "source_offset": event.source_offset,
        "source_length": event.source_length,
        "offset_status": event.offset_status,
        "time_created": event.time_created,
        "timestamp_quality": event.timestamp_quality,
        "event_data": event.event_data,
        "rendered_message": event.rendered_message,
        "raw_record_hash": event.raw_record_hash,
        "parser_version": event.parser_version,
        "normalization_version": event.normalization_version,
        "normalization_warnings": event.normalization_warnings,
        "schema_version": event.schema_version,
        "source_order": event.source_order,
        "parser_sequence": event.parser_sequence,
    })
}

fn error_export_object(error: &ParserError) -> Value {
    json!({
        "schema_version": error.schema_version,
        "error_id": error.error_id,
        "parse_request_id": error.parse_request_id,
        "source_artifact_id": error.source_artifact_id,
        "error_code": error.error_code,
        "error_message": error.error_message,
        "record_id": error.record_id,
        "source_offset": error.source_offset,
        "source_length": error.source_length,
        "parser_state": error.parser_state,
        "severity": error.severity,
        "recoverability": error.recoverability,
        "created_at": error.created_at,
    })
}

fn render_csv(events: &[NormalizedEvent], request: &ExportRequest) -> Result<String, ExportError> {
    let mut writer = csv::WriterBuilder::new()
        .flexible(true)
        .from_writer(Vec::new());
    writer
        .write_record(CSV_COLUMNS)
        .map_err(|err| ExportError::Serialization(err.to_string()))?;
    for event in events {
        let mut row = Vec::with_capacity(CSV_COLUMNS.len());
        for column in CSV_COLUMNS {
            let raw = csv_field(event, column);
            let mut value = if request.neutralize_csv_formulas && is_formula_like(&raw) {
                neutralize_for_export(&raw)
            } else {
                raw
            };
            if let Some(max) = request.max_csv_field_chars {
                if value.chars().count() > max {
                    value = value.chars().take(max).collect();
                }
            }
            row.push(value);
        }
        writer
            .write_record(&row)
            .map_err(|err| ExportError::Serialization(err.to_string()))?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|err| ExportError::Serialization(err.to_string()))?;
    String::from_utf8(bytes).map_err(|err| ExportError::Serialization(err.to_string()))
}

fn csv_field(event: &NormalizedEvent, column: &str) -> String {
    use crate::normalize::types::{OffsetStatus, TimestampQuality};
    match column {
        "normalized_event_id" => event.normalized_event_id.clone(),
        "source_artifact_id" => event.source_artifact_id.clone(),
        "channel" => opt_str(event.channel.as_ref()),
        "provider_name" => opt_str(event.provider_name.as_ref()),
        "event_id" => opt_value(event.event_id.as_ref()),
        "record_id" => opt_value(event.record_id.as_ref()),
        "source_offset" => opt_u64(event.source_offset),
        "source_length" => opt_u64(event.source_length),
        "offset_status" => match event.offset_status {
            OffsetStatus::Exact => "exact",
            OffsetStatus::Approximate => "approximate",
            OffsetStatus::Unavailable => "unavailable",
            OffsetStatus::Calculated => "calculated",
            OffsetStatus::Invalid => "invalid",
        }
        .into(),
        "time_created" => opt_str(event.time_created.as_ref()),
        "timestamp_quality" => match event.timestamp_quality {
            TimestampQuality::Exact => "exact",
            TimestampQuality::Approximate => "approximate",
            TimestampQuality::Inferred => "inferred",
            TimestampQuality::Unknown => "unknown",
            TimestampQuality::Invalid => "invalid",
        }
        .into(),
        "level" => opt_u32(event.level),
        "task" => opt_u32(event.task),
        "opcode" => opt_u32(event.opcode),
        "process_id" => opt_u32(event.process_id),
        "thread_id" => opt_u32(event.thread_id),
        "activity_id" => opt_str(event.activity_id.as_ref()),
        "related_activity_id" => opt_str(event.related_activity_id.as_ref()),
        "rendered_message" => opt_str(event.rendered_message.as_ref()),
        "raw_record_hash" => opt_str(event.raw_record_hash.as_ref()),
        "parser_version" => event.parser_version.clone(),
        "normalization_version" => event.normalization_version.clone(),
        _ => String::new(),
    }
}

fn opt_str(value: Option<&String>) -> String {
    value.cloned().unwrap_or_default()
}

fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(String::new, |v| v.to_string())
}

fn opt_u32(value: Option<u32>) -> String {
    value.map_or_else(String::new, |v| v.to_string())
}

fn opt_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

fn canonical_json(value: &Value) -> Result<String, ExportError> {
    let sorted = sort_value(value.clone());
    serde_json::to_string(&sorted).map_err(|err| ExportError::Serialization(err.to_string()))
}
