//! Safe XML intake — XXE/DTD/network disabled; distinct policy classifications.

use crate::error::{IntakeError, QuarantineReason, XmlPolicyClass};
use crate::formats::{ParseContext, ParseOutcome};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use serde_json::{json, Map, Value};

/// Parse XML without resolving external entities, DTDs, or network resources.
///
/// # Errors
/// Returns distinctly classified quarantine reasons for policy vs malformed cases.
pub fn parse_xml(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    if bytes.len() as u64 > ctx.limits.max_file_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "XML exceeds max_file_size_bytes",
            "max_file_size_bytes",
        ));
    }

    // Pre-scan for forbidden constructs before any expansion.
    preflight_xml_policy(bytes)?;

    let text = std::str::from_utf8(bytes).map_err(|_| {
        IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "XML content is not valid UTF-8",
        )
    })?;

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    // quick-xml does not resolve external entities by default; still reject DTD/ENTITY.

    let mut depth = 0_u32;
    let mut max_depth = 0_u32;
    let mut element_count = 0_u32;
    let mut records: Vec<Map<String, Value>> = Vec::new();
    let mut buf_events = 0_u32;

    ctx.account_memory(bytes.len() as u64, "xml_input_buffer")?;
    loop {
        ctx.check_timeout()?;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                depth = depth.saturating_add(1);
                max_depth = max_depth.max(depth);
                if depth > ctx.limits.max_xml_nesting_depth {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML nesting exceeds max_xml_nesting_depth",
                        Some("max_xml_nesting_depth"),
                    ));
                }
                element_count = element_count.saturating_add(1);
                if element_count > ctx.limits.max_xml_element_count {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML element count exceeds max_xml_element_count",
                        Some("max_xml_element_count"),
                    ));
                }
                let attrs = e.attributes().count();
                if attrs > ctx.limits.max_xml_attribute_count as usize {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML attribute count exceeds max_xml_attribute_count",
                        Some("max_xml_attribute_count"),
                    ));
                }
                // Reject xsi:schemaLocation / remote namespace fetches — treat as unsafe ref.
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
                    let val = String::from_utf8_lossy(&attr.value);
                    if key.ends_with("schemaLocation")
                        || key.ends_with("noNamespaceSchemaLocation")
                        || val.starts_with("http://")
                        || val.starts_with("https://")
                        || val.starts_with("file://")
                    {
                        // Attribute values that look like external refs are policy violations,
                        // not necessarily malformed XML.
                        if key.contains("schemaLocation")
                            || val.starts_with("http://")
                            || val.starts_with("https://")
                            || val.starts_with("file://")
                        {
                            return Err(policy_err(
                                XmlPolicyClass::UnsafeExternalReference,
                                format!("unsafe external reference in attribute {key}"),
                                None,
                            ));
                        }
                    }
                }
                if records.len() < 64 {
                    let mut rec = Map::new();
                    rec.insert(
                        "element".into(),
                        Value::String(String::from_utf8_lossy(e.name().as_ref()).into()),
                    );
                    rec.insert("depth".into(), Value::from(depth));
                    records.push(rec);
                }
            }
            Ok(Event::Empty(e)) => {
                element_count = element_count.saturating_add(1);
                if element_count > ctx.limits.max_xml_element_count {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML element count exceeds max_xml_element_count",
                        Some("max_xml_element_count"),
                    ));
                }
                let attrs = e.attributes().count();
                if attrs > ctx.limits.max_xml_attribute_count as usize {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML attribute count exceeds max_xml_attribute_count",
                        Some("max_xml_attribute_count"),
                    ));
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Text(t)) => {
                let raw = t.as_ref();
                if raw.len() > ctx.limits.max_xml_text_node_size as usize {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML text node exceeds max_xml_text_node_size",
                        Some("max_xml_text_node_size"),
                    ));
                }
            }
            Ok(Event::CData(t)) => {
                if t.as_ref().len() > ctx.limits.max_xml_text_node_size as usize {
                    return Err(policy_err(
                        XmlPolicyClass::ParserResourceLimit,
                        "XML CDATA exceeds max_xml_text_node_size",
                        Some("max_xml_text_node_size"),
                    ));
                }
            }
            Ok(Event::PI(pi)) => {
                // Do not execute processing instructions; record warning.
                warnings.push(format!(
                    "processing instruction ignored (never executed): {}",
                    String::from_utf8_lossy(pi.as_ref())
                        .chars()
                        .take(64)
                        .collect::<String>()
                ));
            }
            Ok(Event::DocType(dt)) => {
                let body = String::from_utf8_lossy(dt.as_ref()).to_ascii_lowercase();
                if body.contains("system") || body.contains("public") || body.contains("http") {
                    return Err(policy_err(
                        XmlPolicyClass::ExternalDtdPolicyViolation,
                        "external DTD retrieval disabled",
                        None,
                    ));
                }
                if body.contains("entity") {
                    return Err(policy_err(
                        XmlPolicyClass::ExternalEntityPolicyViolation,
                        "DTD entity declarations disabled",
                        None,
                    ));
                }
                warnings.push("internal DTD present but entities are not expanded".into());
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(policy_err(
                    XmlPolicyClass::MalformedXml,
                    format!("malformed XML: {err}"),
                    None,
                ));
            }
        }
        buf_events = buf_events.saturating_add(1);
        if buf_events > ctx.limits.max_xml_element_count.saturating_mul(4) {
            return Err(policy_err(
                XmlPolicyClass::ParserResourceLimit,
                "XML event count resource limit",
                Some("max_xml_element_count"),
            ));
        }
    }

    if depth != 0 {
        return Err(policy_err(
            XmlPolicyClass::MalformedXml,
            "XML elements not balanced",
            None,
        ));
    }

    manifest
        .format_metadata
        .insert("element_count".into(), json!(element_count));
    manifest
        .format_metadata
        .insert("max_depth".into(), json!(max_depth));
    manifest.format_metadata.insert(
        "external_entity_resolution".into(),
        Value::String("disabled".into()),
    );
    manifest.format_metadata.insert(
        "external_dtd_retrieval".into(),
        Value::String("disabled".into()),
    );
    manifest.format_metadata.insert(
        "network_access_during_parse".into(),
        Value::String("disabled".into()),
    );
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    manifest.warnings.append(&mut warnings.clone());
    Ok(ParseOutcome {
        manifest,
        records,
        warnings,
    })
}

fn policy_err(class: XmlPolicyClass, detail: impl Into<String>, rule: Option<&str>) -> IntakeError {
    let reason = class.to_reason();
    match rule {
        Some(r) => IntakeError::quarantine_rule(reason, detail, r),
        None => IntakeError::quarantine(reason, detail),
    }
}

fn preflight_xml_policy(bytes: &[u8]) -> Result<(), IntakeError> {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    if lower.contains("<!entity") {
        return Err(policy_err(
            XmlPolicyClass::ExternalEntityPolicyViolation,
            "ENTITY declaration rejected",
            None,
        ));
    }
    if lower.contains("<!doctype")
        && (lower.contains(" system ")
            || lower.contains(" public ")
            || lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("file://"))
    {
        return Err(policy_err(
            XmlPolicyClass::ExternalDtdPolicyViolation,
            "external DTD in DOCTYPE rejected",
            None,
        ));
    }
    // Reject XInclude / remote stylesheet hints as unsafe external references.
    if lower.contains("http://www.w3.org/2001/xinclude")
        || lower.contains("xi:include")
        || lower.contains("xml-stylesheet") && lower.contains("href=")
    {
        return Err(policy_err(
            XmlPolicyClass::UnsafeExternalReference,
            "XInclude or external stylesheet reference rejected",
            None,
        ));
    }
    Ok(())
}
