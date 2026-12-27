//! Normalized EVTX event, parse-result, and parser-error models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::limits::ParserLimits;
use super::source::SourceReference;

/// Allowed parse statuses. `complete` is forbidden when any record is unaccounted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    /// Every record accounted for with no failures or skips.
    Complete,
    /// Some records failed or were skipped; successes are preserved.
    Partial,
    /// Parsing failed before usable output.
    Failed,
    /// Input was quarantined and must not be treated as complete evidence.
    Quarantined,
    /// A configured resource limit stopped parsing.
    ResourceLimited,
    /// Operator or system cancelled the parse.
    Cancelled,
}

impl ParseStatus {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Quarantined => "quarantined",
            Self::ResourceLimited => "resource_limited",
            Self::Cancelled => "cancelled",
        }
    }
}

/// How a source byte offset was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OffsetStatus {
    /// Exact byte offset from the EVTX framing.
    Exact,
    /// Approximate location.
    Approximate,
    /// No byte offset is available.
    Unavailable,
    /// Offset was calculated from framing metadata.
    Calculated,
    /// An offset was present but failed validation.
    Invalid,
}

/// Quality of the normalized timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampQuality {
    /// Taken from the event's own `TimeCreated/@SystemTime`, converted to UTC.
    Exact,
    /// Approximate.
    Approximate,
    /// The event has no `SystemTime`; this is the time the record was written.
    Inferred,
    /// Timestamp missing.
    Unknown,
    /// Timestamp present but invalid.
    Invalid,
}

/// Resource-limit outcome recorded in parse metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceLimitStatus {
    /// Within configured limits.
    WithinLimits,
    /// Approaching a configured limit (informational).
    Approaching,
    /// Limit exceeded; parse stopped safely.
    Exceeded,
    /// Limit status could not be determined.
    Unknown,
}

/// Integrity of the source artifact relative to the declared hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    /// Declared SHA-256 matched measured bytes.
    Verified,
    /// No hash was provided to verify.
    Unverified,
    /// Declared SHA-256 did not match.
    Mismatch,
    /// Hash unavailable.
    Unavailable,
}

/// Encoding label for one event-data field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDataEncodingLabel {
    /// Unicode text.
    Utf16,
    /// Typed numeric / GUID / SID / boolean string form.
    TypedString,
    /// Opaque bytes as lowercase hex.
    Hex,
    /// Explicit null in the source.
    NullValue,
    /// Unsupported type; bytes preserved as hex when possible.
    Unsupported,
}

impl EventDataEncodingLabel {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Utf16 => "utf16",
            Self::TypedString => "typed_string",
            Self::Hex => "hex",
            Self::NullValue => "null_value",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One preserved EventData / UserData field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDataEntry {
    /// Field name when provided by the source.
    pub name: Option<String>,
    /// Preserved value (text or hex). Null when the source value is null.
    pub value: Option<String>,
    /// How the value was derived.
    pub encoding: EventDataEncodingLabel,
    /// True when the source value is null or otherwise unavailable.
    pub unavailable: bool,
}

/// Parser error severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserSeverity {
    /// Informational.
    Info,
    /// Warning.
    Warning,
    /// Error.
    Error,
    /// Critical failure.
    Critical,
}

/// Whether parsing may continue after this error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserRecoverability {
    /// Safe to continue.
    Recoverable,
    /// Must stop.
    NonRecoverable,
    /// Unknown.
    Unknown,
}

/// Parser error state classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserErrorState {
    /// Non-fatal warning.
    Warning,
    /// Single-record failure.
    RecordFailure,
    /// Whole-file failure.
    FileFailure,
    /// Resource limit failure.
    ResourceFailure,
    /// Export failure.
    ExportFailure,
    /// Integrity failure.
    IntegrityFailure,
}

/// Structured parser error. Never replaced with an empty successful record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserError {
    /// Schema contract version.
    pub schema_version: String,
    /// Error identifier (UUIDv7).
    pub error_id: String,
    /// Parse request identifier.
    pub parse_request_id: String,
    /// Source artifact identifier.
    pub source_artifact_id: String,
    /// Stable error code.
    pub error_code: String,
    /// Operator-visible message (no secrets / stack traces).
    pub error_message: String,
    /// Record ID when known.
    pub record_id: Option<Value>,
    /// Source offset when known.
    pub source_offset: Option<u64>,
    /// Source length when known.
    pub source_length: Option<u64>,
    /// Parser state classification.
    pub parser_state: ParserErrorState,
    /// Severity.
    pub severity: ParserSeverity,
    /// Recoverability.
    pub recoverability: ParserRecoverability,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// One normalized Windows event record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    /// Deterministic HideEyeSaw normalized event id (SHA-256 hex).
    pub normalized_event_id: String,
    /// Source artifact id.
    pub source_artifact_id: String,
    /// SHA-256 of the source EVTX artifact.
    pub source_sha256: String,
    /// Schema contract version.
    pub schema_version: String,
    /// Channel when available.
    pub channel: Option<String>,
    /// Provider name when available.
    pub provider_name: Option<String>,
    /// Provider GUID when available.
    pub provider_guid: Option<String>,
    /// Event ID when available (number or original string).
    pub event_id: Option<Value>,
    /// Event version when available.
    pub event_version: Option<u32>,
    /// Level when available.
    pub level: Option<u32>,
    /// Task when available.
    pub task: Option<u32>,
    /// Opcode when available.
    pub opcode: Option<u32>,
    /// Keywords when available (original representation).
    pub keywords: Option<String>,
    /// Record ID when available.
    pub record_id: Option<Value>,
    /// Exact source byte offset when available.
    pub source_offset: Option<u64>,
    /// Source record length when available.
    pub source_length: Option<u64>,
    /// Offset status.
    pub offset_status: OffsetStatus,
    /// Reason an offset is unavailable or invalid.
    pub offset_unavailable_reason: Option<String>,
    /// UTC timestamp string when available.
    pub time_created: Option<String>,
    /// Original FILETIME ticks behind `time_created`.
    pub time_created_filetime: Option<u64>,
    /// FILETIME ticks in the record header: when the record was written to the log.
    pub record_written_filetime: Option<u64>,
    /// Timestamp quality.
    pub timestamp_quality: TimestampQuality,
    /// Computer when available.
    pub computer: Option<String>,
    /// User identifier when available.
    pub user_identifier: Option<String>,
    /// Process ID when available.
    pub process_id: Option<u32>,
    /// Thread ID when available.
    pub thread_id: Option<u32>,
    /// Activity ID when available.
    pub activity_id: Option<String>,
    /// Related activity ID when available.
    pub related_activity_id: Option<String>,
    /// Event data fields (never treated as authoritative over raw bytes).
    pub event_data: Vec<EventDataEntry>,
    /// Source values with no field of their own, named by element path.
    pub other_fields: Vec<EventDataEntry>,
    /// Rendered message when present in the record; never a substitute for event_data.
    pub rendered_message: Option<String>,
    /// Forensic source reference string.
    pub raw_record_reference: String,
    /// SHA-256 of the raw record bytes when safely available.
    pub raw_record_hash: Option<String>,
    /// Parser name.
    pub parser_name: String,
    /// Parser version.
    pub parser_version: String,
    /// Normalization version.
    pub normalization_version: String,
    /// Order observed by the parser (0-based).
    pub source_order: u64,
    /// Parser sequence number (same as source_order unless records are filtered).
    pub parser_sequence: u64,
    /// Source-preservation contract object.
    pub source_reference: SourceReference,
    /// Normalization warnings for this record.
    pub normalization_warnings: Vec<String>,
    /// Record creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Result of an authorized EVTX normalize request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvtxParseResult {
    /// Schema version.
    pub schema_version: String,
    /// Parse request id.
    pub parse_request_id: String,
    /// Case the parse was authorized in. Exports are authorized in the same case.
    pub case_id: String,
    /// Source artifact id.
    pub source_artifact_id: String,
    /// Source SHA-256 of the EVTX bytes parsed.
    pub source_sha256: String,
    /// Parser name.
    pub parser_name: String,
    /// Parser version.
    pub parser_version: String,
    /// Normalization version.
    pub normalization_version: String,
    /// Parse status (never `complete` when failures/skips exist).
    pub parse_status: ParseStatus,
    /// Total records accounted for (success + failed + skipped).
    pub record_count: u64,
    /// Successfully normalized records.
    pub successfully_parsed_count: u64,
    /// Failed records (explicit errors).
    pub failed_record_count: u64,
    /// Skipped records (explicit reasons).
    pub skipped_record_count: u64,
    /// Warning count.
    pub warning_count: u64,
    /// Error count.
    pub error_count: u64,
    /// Normalized records (successes only; failures are in `errors`).
    pub records: Vec<NormalizedEvent>,
    /// Structured parser errors (including per-record failures).
    pub errors: Vec<ParserError>,
    /// Aggregate warnings.
    pub warnings: Vec<String>,
    /// Resource-limit status.
    pub resource_limit_status: ResourceLimitStatus,
    /// Integrity status versus declared source hash.
    pub integrity_status: IntegrityStatus,
    /// Active limits recorded in metadata.
    pub active_limits: ParserLimits,
    /// Last successfully processed parser sequence when known.
    pub last_successful_sequence: Option<u64>,
    /// First sequence that could not be processed when known.
    pub first_failed_sequence: Option<u64>,
    /// Parser audit events for this request.
    pub audit_events: Vec<super::audit::ParserAuditEvent>,
    /// Completion timestamp.
    pub completed_at: DateTime<Utc>,
}

impl EvtxParseResult {
    /// True when status is `complete` and counts prove every record succeeded.
    #[must_use]
    pub fn is_truly_complete(&self) -> bool {
        self.parse_status == ParseStatus::Complete
            && self.failed_record_count == 0
            && self.skipped_record_count == 0
            && self.error_count == 0
            && self.successfully_parsed_count == self.record_count
    }
}
