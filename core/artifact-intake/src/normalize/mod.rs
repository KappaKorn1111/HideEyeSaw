//! Authorized EVTX parse, normalize, and export (Prompt 08).
//!
//! Builds on the bounded EVTX framing and binary-XML decoder used by intake.
//! Original EVTX bytes are never modified. Event strings are never executed.
//! Records that cannot be parsed are counted and reported — never silently discarded.

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::needless_pass_by_value,
    clippy::module_name_repetitions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::manual_let_else,
    clippy::option_if_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::items_after_statements,
    clippy::assigning_clones,
    clippy::default_trait_access,
    clippy::match_same_arms,
    clippy::similar_names
)]

mod audit;
mod export;
mod identity;
mod limits;
mod ordering;
mod parser;
mod source;
mod types;

pub use audit::{ParserAuditEvent, ParserAuditKind};
pub use export::{
    export_csv, export_json_array, export_json_lines, export_parse_summary, ExportError,
    ExportFormat, ExportRequest, ExportResult, CSV_COLUMNS,
};
pub use identity::{
    normalized_event_id, raw_record_hash, NORMALIZATION_VERSION, PARSER_NAME, PARSER_VERSION,
    SCHEMA_VERSION,
};
pub use limits::ParserLimits;
pub use ordering::{sort_normalized_events, ORDERING_VERSION};
pub use parser::{parse_evtx_normalize, NormalizeError, ParseConfig, ParseRequest};
pub use source::{
    validate_source_reference, ReferenceKind, ReferenceStatus, SourceReference,
    SourceValidationError,
};
pub use types::{
    EventDataEncodingLabel, EventDataEntry, EvtxParseResult, IntegrityStatus, NormalizedEvent,
    OffsetStatus, ParseStatus, ParserError, ParserErrorState, ParserRecoverability, ParserSeverity,
    ResourceLimitStatus, TimestampQuality,
};
