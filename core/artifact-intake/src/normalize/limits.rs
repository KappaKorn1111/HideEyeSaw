//! Configurable EVTX parser resource limits with safe production defaults.

use serde::{Deserialize, Serialize};

/// Resource limits for authorized EVTX normalization and export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ParserLimits {
    /// Maximum EVTX file size in bytes.
    pub max_evtx_file_size_bytes: u64,
    /// Maximum record count.
    pub max_record_count: u64,
    /// Maximum decoded size per record of all event-data and other field names and values.
    pub max_event_data_size: u64,
    /// Maximum rendered-message size per record.
    pub max_rendered_message_size: u64,
    /// Maximum accounted parser memory in bytes.
    pub max_parser_memory_bytes: u64,
    /// Maximum processing time in seconds.
    pub max_processing_time_seconds: u64,
    /// Maximum output record count retained.
    pub max_output_record_count: u64,
    /// Maximum export size in bytes.
    pub max_export_size_bytes: u64,
    /// Maximum concurrent parsing jobs in one workspace, across processes.
    pub max_concurrent_parsing_jobs: u32,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self::production()
    }
}

impl ParserLimits {
    /// Safe production defaults.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            max_evtx_file_size_bytes: 64 * 1024 * 1024,
            max_record_count: 500_000,
            max_event_data_size: 65_536,
            max_rendered_message_size: 16_384,
            max_parser_memory_bytes: 512 * 1024 * 1024,
            max_processing_time_seconds: 300,
            max_output_record_count: 500_000,
            max_export_size_bytes: 256 * 1024 * 1024,
            max_concurrent_parsing_jobs: 4,
        }
    }

    /// Tight limits for hostile-input and unit tests.
    #[must_use]
    pub const fn fixture() -> Self {
        Self {
            max_evtx_file_size_bytes: 4 * 1024 * 1024,
            max_record_count: 1_000,
            max_event_data_size: 8_192,
            max_rendered_message_size: 2_048,
            max_parser_memory_bytes: 32 * 1024 * 1024,
            max_processing_time_seconds: 30,
            max_output_record_count: 1_000,
            max_export_size_bytes: 8 * 1024 * 1024,
            max_concurrent_parsing_jobs: 2,
        }
    }
}
