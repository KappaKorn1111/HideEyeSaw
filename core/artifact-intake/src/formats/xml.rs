//! Safe XML intake — nothing external is resolved, and policy violations are classified.

use super::{check_file_size, ParseContext, ParseOutcome, RecordLog, WarningLog};
use crate::error::{IntakeError, QuarantineReason, XmlPolicyClass};
use crate::manifest::IntakeManifest;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde_json::{json, Map, Value};

const XINCLUDE_NS: &[u8] = b"http://www.w3.org/2001/XInclude";

/// Parse XML without resolving external entities, DTDs, or network resources.
///
/// # Errors
/// Returns distinctly classified quarantine reasons for policy vs malformed cases.
pub fn parse_xml(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    check_file_size(bytes, ctx.limits)?;
    let mut warnings = WarningLog::default();
    let text = std::str::from_utf8(bytes).map_err(|_| encoding_error("XML is not valid UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut reader = NsReader::from_str(text);
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.check_comments = true;

    let limits = ctx.limits;
    let mut depth = 0_u32;
    let mut max_depth = 0_u32;
    let mut elements = 0_u32;
    let mut roots = 0_u32;
    let mut urls = 0_u64;
    let mut records = RecordLog::new(*ctx);

    loop {
        ctx.guard.check_time()?;
        let event = reader.read_event().map_err(|_| {
            malformed(format!(
                "malformed XML near byte {}",
                reader.error_position()
            ))
        })?;
        match event {
            Event::Start(start) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
                max_depth = max_depth.max(depth);
                elements += 1;
                limit(depth, limits.max_xml_nesting_depth, "max_xml_nesting_depth")?;
                limit(
                    elements,
                    limits.max_xml_element_count,
                    "max_xml_element_count",
                )?;
                urls += check_element(&reader, &start, limits.max_xml_attribute_count)?;
                let name = String::from_utf8_lossy(start.name().as_ref()).into_owned();
                let cost = 256 + name.len();
                let record = Map::from_iter([
                    ("element".into(), Value::String(name)),
                    ("depth".into(), json!(depth)),
                ]);
                records.push(record, cost)?;
            }
            Event::End(_) => depth -= 1,
            Event::Text(text) => {
                limit(
                    text.len() as u32,
                    limits.max_xml_text_node_size,
                    "max_xml_text_node_size",
                )?;
                let value = text
                    .unescape()
                    .map_err(|_| malformed("undeclared or malformed entity in XML text"))?;
                if depth == 0 && !value.trim().is_empty() {
                    return Err(malformed("text outside the XML root element"));
                }
            }
            Event::CData(data) => {
                limit(
                    data.len() as u32,
                    limits.max_xml_text_node_size,
                    "max_xml_text_node_size",
                )?;
                if depth == 0 {
                    return Err(malformed("CDATA outside the XML root element"));
                }
            }
            Event::PI(pi) => {
                let target = String::from_utf8_lossy(pi.target()).into_owned();
                if target == "xml-stylesheet" {
                    return Err(policy_err(
                        XmlPolicyClass::UnsafeExternalReference,
                        "external stylesheet reference",
                    ));
                }
                warnings.push(format!("processing instruction not executed: {target}"));
            }
            Event::DocType(doctype) => {
                check_doctype(&String::from_utf8_lossy(&doctype))?;
                warnings.push("internal DTD present; it was not applied");
            }
            Event::Decl(decl) => {
                if let Some(encoding) = decl.encoding() {
                    let encoding = encoding.map_err(|_| malformed("malformed XML declaration"))?;
                    if !encoding.eq_ignore_ascii_case(b"utf-8")
                        && !encoding.eq_ignore_ascii_case(b"us-ascii")
                    {
                        return Err(encoding_error("declared XML encoding is not supported"));
                    }
                }
            }
            Event::Eof => break,
            Event::Empty(_) | Event::Comment(_) => {}
        }
    }
    if depth != 0 {
        return Err(malformed("XML ended before every element was closed"));
    }
    if roots != 1 {
        return Err(malformed("XML must have exactly one root element"));
    }
    if urls > 0 {
        warnings.push(format!(
            "{urls} URL-valued attributes recorded as data, not followed"
        ));
    }

    let meta = &mut manifest.format_metadata;
    meta.insert("element_count".into(), json!(elements));
    meta.insert("max_depth".into(), json!(max_depth));
    meta.insert("external_entity_resolution".into(), json!("disabled"));
    meta.insert("external_dtd_retrieval".into(), json!("disabled"));
    let records = records.finish(&mut warnings);
    Ok(ParseOutcome {
        manifest,
        records,
        warnings: warnings.finish(),
    })
}

/// Validate an element's names and attributes; returns how many attributes hold URLs.
fn check_element(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    max_attributes: u32,
) -> Result<u64, IntakeError> {
    check_name(start.name().as_ref())?;
    match reader.resolve_element(start.name()).0 {
        ResolveResult::Unknown(_) => return Err(malformed("undeclared XML namespace prefix")),
        ResolveResult::Bound(ns) if ns.as_ref() == XINCLUDE_NS => {
            return Err(policy_err(
                XmlPolicyClass::UnsafeExternalReference,
                "XInclude reference",
            ))
        }
        _ => {}
    }
    let mut count = 0_u32;
    let mut urls = 0_u64;
    for attribute in start.attributes() {
        count += 1;
        limit(count, max_attributes, "max_xml_attribute_count")?;
        let attribute = attribute.map_err(|_| malformed("malformed XML attribute"))?;
        check_name(attribute.key.as_ref())?;
        let value = attribute
            .unescape_value()
            .map_err(|_| malformed("undeclared or malformed entity in XML attribute"))?;
        if attribute.key.as_namespace_binding().is_some() {
            continue;
        }
        let (namespace, local) = reader.resolve_attribute(attribute.key);
        if matches!(namespace, ResolveResult::Unknown(_)) {
            return Err(malformed("undeclared XML namespace prefix"));
        }
        if matches!(
            local.as_ref(),
            b"schemaLocation" | b"noNamespaceSchemaLocation"
        ) {
            return Err(policy_err(
                XmlPolicyClass::UnsafeExternalReference,
                "external schema reference",
            ));
        }
        if value.contains("://") {
            urls += 1;
        }
    }
    Ok(urls)
}

fn check_name(name: &[u8]) -> Result<(), IntakeError> {
    let bad_start = |b: u8| b.is_ascii_digit() || matches!(b, b'-' | b'.' | b':');
    let bad = |b: &u8| b.is_ascii_control() || b"<>&\"'/=!?;,()[]{}*+@#$%^|\\~`".contains(b);
    if name.first().map_or(true, |b| bad_start(*b)) || name.iter().any(bad) {
        return Err(malformed("invalid XML name"));
    }
    Ok(())
}

fn check_doctype(body: &str) -> Result<(), IntakeError> {
    let lower = body.to_ascii_lowercase();
    if lower.contains("<!entity") {
        return Err(policy_err(
            XmlPolicyClass::ExternalEntityPolicyViolation,
            "entity declarations are not allowed",
        ));
    }
    let external_id = lower.split('[').next().unwrap_or_default();
    if external_id
        .split_ascii_whitespace()
        .nth(1)
        .is_some_and(|word| word.starts_with("system") || word.starts_with("public"))
    {
        return Err(policy_err(
            XmlPolicyClass::ExternalDtdPolicyViolation,
            "external DTDs are not allowed",
        ));
    }
    Ok(())
}

fn limit(value: u32, max: u32, rule: &str) -> Result<(), IntakeError> {
    if value > max {
        return Err(IntakeError::quarantine_rule(
            XmlPolicyClass::ParserResourceLimit.to_reason(),
            format!("XML exceeds {rule}"),
            rule,
        ));
    }
    Ok(())
}

fn malformed(detail: impl Into<String>) -> IntakeError {
    policy_err(XmlPolicyClass::MalformedXml, detail)
}

fn encoding_error(detail: &str) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::InvalidEncoding, detail)
}

fn policy_err(class: XmlPolicyClass, detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(class.to_reason(), detail)
}
