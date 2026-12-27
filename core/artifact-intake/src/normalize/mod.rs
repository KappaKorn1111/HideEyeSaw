//! Authorized EVTX parse, normalize, and export (Prompt 08).
//!
//! Builds on the bounded EVTX framing and binary-XML decoder used by intake.
//! Original EVTX bytes are never modified. Event strings are never executed.
//! Records that cannot be parsed are counted and reported — never silently discarded.

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::module_name_repetitions
)]

mod audit;
mod export;
mod identity;
mod limits;
mod ordering;
mod parser;
mod session;
mod source;
mod types;

pub use audit::{ParserAuditEvent, ParserAuditKind};
pub use export::{ExportError, ExportFormat, ExportReceipt, ExportRequest, CSV_COLUMNS};
pub use identity::{
    normalized_event_id, raw_record_hash, NORMALIZATION_VERSION, PARSER_NAME, PARSER_VERSION,
    SCHEMA_VERSION,
};
pub use limits::ParserLimits;
pub use ordering::{compare_normalized_events, sort_normalized_events, ORDERING_VERSION};
pub use parser::{ParseConfig, ParseRequest};
pub use session::{NormalizeError, Normalizer};
pub use source::{
    validate_normalized_event, validate_source_reference, ReferenceKind, ReferenceStatus,
    SourceReference, SourceValidationError,
};
pub use types::{
    EventDataEncodingLabel, EventDataEntry, EvtxParseResult, IntegrityStatus, NormalizedEvent,
    OffsetStatus, ParseStatus, ParserError, ParserErrorState, ParserRecoverability, ParserSeverity,
    ResourceLimitStatus, TimestampQuality,
};
