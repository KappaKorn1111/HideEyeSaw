//! Configurable intake resource limits with safe production defaults.

use serde::{Deserialize, Serialize};

/// Resource limits for the HideEyeSaw artifact-intake pipeline.
///
/// Limits are always enforced. There is no undocumented environment variable
/// that disables them globally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeLimits {
    /// Maximum individual file size in bytes.
    pub max_file_size_bytes: u64,
    /// Maximum total intake size in bytes (directories / multi-member).
    pub max_total_intake_size_bytes: u64,
    /// Maximum ZIP archive compressed size.
    pub max_zip_archive_size_bytes: u64,
    /// Maximum ZIP entry count.
    pub max_zip_entry_count: u32,
    /// Maximum total uncompressed ZIP size.
    pub max_zip_uncompressed_size_bytes: u64,
    /// Maximum compression ratio (uncompressed / compressed); denominator > 0 required.
    pub max_zip_compression_ratio: u32,
    /// Maximum ZIP member path depth.
    pub max_zip_path_depth: u32,
    /// Maximum directory recursion depth.
    pub max_directory_recursion_depth: u32,
    /// Maximum directory file count.
    pub max_directory_file_count: u32,
    /// Maximum JSON nesting depth.
    pub max_json_nesting_depth: u32,
    /// Maximum JSON object key count (per object).
    pub max_json_object_key_count: u32,
    /// Maximum JSON array length.
    pub max_json_array_length: u32,
    /// Maximum JSON string length in bytes.
    pub max_json_string_length: u32,
    /// Maximum XML nesting depth.
    pub max_xml_nesting_depth: u32,
    /// Maximum XML element count.
    pub max_xml_element_count: u32,
    /// Maximum XML attribute count (per element).
    pub max_xml_attribute_count: u32,
    /// Maximum XML text-node size in bytes.
    pub max_xml_text_node_size: u32,
    /// Maximum CSV row count.
    pub max_csv_row_count: u32,
    /// Maximum CSV column count.
    pub max_csv_column_count: u32,
    /// Maximum CSV field length in bytes.
    pub max_csv_field_length: u32,
    /// Maximum EVTX record count.
    pub max_evtx_record_count: u32,
    /// Maximum manifest child entry count.
    pub max_manifest_entry_count: u32,
    /// Maximum processing time in seconds.
    pub max_processing_time_seconds: u64,
    /// Soft memory ceiling in bytes for parser working sets.
    pub max_memory_bytes: u64,
    /// Maximum concurrent intake jobs (enforced by callers/orchestration).
    pub max_concurrent_intake_jobs: u32,
    /// Maximum temporary storage usage in bytes.
    pub max_temporary_storage_bytes: u64,
    /// Maximum per-entry uncompressed ZIP size.
    pub max_zip_entry_uncompressed_bytes: u64,
}

impl Default for IntakeLimits {
    fn default() -> Self {
        Self::production()
    }
}

impl IntakeLimits {
    /// Safe production defaults (fail closed, conservative).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            max_file_size_bytes: 64 * 1024 * 1024,
            max_total_intake_size_bytes: 256 * 1024 * 1024,
            max_zip_archive_size_bytes: 64 * 1024 * 1024,
            max_zip_entry_count: 10_000,
            max_zip_uncompressed_size_bytes: 256 * 1024 * 1024,
            max_zip_compression_ratio: 100,
            max_zip_path_depth: 32,
            max_directory_recursion_depth: 32,
            max_directory_file_count: 10_000,
            max_json_nesting_depth: 32,
            max_json_object_key_count: 10_000,
            max_json_array_length: 100_000,
            max_json_string_length: 1_048_576,
            max_xml_nesting_depth: 32,
            max_xml_element_count: 100_000,
            max_xml_attribute_count: 256,
            max_xml_text_node_size: 1_048_576,
            max_csv_row_count: 1_000_000,
            max_csv_column_count: 512,
            max_csv_field_length: 1_048_576,
            max_evtx_record_count: 500_000,
            max_manifest_entry_count: 50_000,
            max_processing_time_seconds: 300,
            max_memory_bytes: 512 * 1024 * 1024,
            max_concurrent_intake_jobs: 4,
            max_temporary_storage_bytes: 512 * 1024 * 1024,
            max_zip_entry_uncompressed_bytes: 64 * 1024 * 1024,
        }
    }

    /// Tight limits for unit tests (deterministic, fast failure).
    #[must_use]
    pub const fn test_tight() -> Self {
        Self {
            max_file_size_bytes: 16_384,
            max_total_intake_size_bytes: 32_768,
            max_zip_archive_size_bytes: 8_192,
            max_zip_entry_count: 8,
            max_zip_uncompressed_size_bytes: 16_384,
            max_zip_compression_ratio: 10,
            max_zip_path_depth: 4,
            max_directory_recursion_depth: 4,
            max_directory_file_count: 8,
            max_json_nesting_depth: 4,
            max_json_object_key_count: 16,
            max_json_array_length: 16,
            max_json_string_length: 256,
            max_xml_nesting_depth: 4,
            max_xml_element_count: 32,
            max_xml_attribute_count: 8,
            max_xml_text_node_size: 256,
            max_csv_row_count: 16,
            max_csv_column_count: 8,
            max_csv_field_length: 128,
            max_evtx_record_count: 16,
            max_manifest_entry_count: 32,
            max_processing_time_seconds: 5,
            max_memory_bytes: 4 * 1024 * 1024,
            // Keep high so parallel cargo tests do not collide; concurrency is
            // covered by a dedicated unit test with an explicit ceiling of 1.
            max_concurrent_intake_jobs: 64,
            max_temporary_storage_bytes: 4 * 1024 * 1024,
            max_zip_entry_uncompressed_bytes: 4_096,
        }
    }
}

/// Overflow-safe compression ratio check.
///
/// Returns `None` when `compressed == 0` (caller must handle zero-size entries
/// explicitly). Returns whether `uncompressed / compressed` exceeds `max_ratio`
/// using checked multiplication: `uncompressed > max_ratio * compressed`.
#[must_use]
pub fn compression_ratio_exceeded(
    uncompressed: u64,
    compressed: u64,
    max_ratio: u32,
) -> Option<bool> {
    if compressed == 0 {
        return None;
    }
    let max_ratio = u64::from(max_ratio);
    match compressed.checked_mul(max_ratio) {
        Some(limit) => Some(uncompressed > limit),
        // Overflow means the allowed uncompressed size is enormous; treat as not exceeded
        // only when uncompressed cannot exceed u64::MAX (always true); still apply absolute caps.
        None => Some(false),
    }
}
