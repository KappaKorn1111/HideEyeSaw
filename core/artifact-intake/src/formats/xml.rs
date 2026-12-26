//! Safe XML intake — XXE/DTD/network disabled; distinct policy classifications.

use crate::error::{IntakeError, QuarantineReason, XmlPolicyClass};
use crate::formats::{note_projection, ParseContext, ParseOutcome};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use quick_xml::events::{BytesDecl, BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde_json::{json, Map, Value};

const MAX_PROJECTED_ELEMENTS: usize = 64;

/// Parse XML without resolving external entities, DTDs, or network resources.
///
/// # Errors
/// Returns distinctly classified quarantine reasons for policy vs malformed cases.
pub fn parse_xml(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    ctx.check_timeout()?;
    let text = std::str::from_utf8(bytes).map_err(|_| not_utf8())?;
    preflight_xml_policy(text)?;

    let mut reader = NsReader::from_str(text);
    let mut scan = Scan {
        ctx,
        depth: 0,
        max_depth: 0,
        elements: 0,
        roots: 0,
        records: Vec::new(),
    };
    let mut processing_instructions = 0_u32;
    let mut internal_dtd = false;

    loop {
        ctx.check_timeout()?;
        let event = reader.read_event().map_err(|err| malformed(&err))?;
        match event {
            Event::Start(element) => {
                scan.element(&reader, &element)?;
                scan.depth += 1;
            }
            Event::Empty(element) => scan.element(&reader, &element)?,
            Event::End(_) => scan.depth = scan.depth.saturating_sub(1),
            Event::Text(node) => {
                scan.text_node(node.len())?;
                let content = node.unescape().map_err(|err| malformed(&err))?;
                if scan.depth == 0
                    && !content
                        .trim_matches(['\u{feff}', ' ', '\t', '\r', '\n'])
                        .is_empty()
                {
                    return Err(malformed(&"text outside the root element"));
                }
            }
            Event::CData(node) => {
                scan.text_node(node.len())?;
                if scan.depth == 0 {
                    return Err(malformed(&"CDATA outside the root element"));
                }
            }
            Event::Decl(declaration) => check_encoding(&declaration)?,
            Event::PI(_) => processing_instructions += 1,
            Event::DocType(doctype) => {
                check_doctype(&doctype)?;
                internal_dtd = true;
            }
            Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if scan.depth != 0 {
        return Err(malformed(&"unclosed element at end of document"));
    }
    if scan.roots != 1 {
        return Err(malformed(&"document must have exactly one root element"));
    }

    let mut warnings = Vec::new();
    if processing_instructions > 0 {
        warnings.push(format!(
            "{processing_instructions} processing instruction(s) ignored; never executed"
        ));
    }
    if internal_dtd {
        warnings.push("internal DTD present but not processed".into());
    }

    note_projection(&mut manifest, scan.records.len(), u64::from(scan.elements));
    for (key, value) in [
        ("element_count", json!(scan.elements)),
        ("max_depth", json!(scan.max_depth)),
        ("external_entity_resolution", json!("disabled")),
        ("external_dtd_retrieval", json!("disabled")),
        ("network_access_during_parse", json!("disabled")),
    ] {
        manifest.format_metadata.insert(key.into(), value);
    }
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    Ok(ParseOutcome {
        manifest,
        records: scan.records,
        warnings,
    })
}

struct Scan<'c> {
    ctx: &'c ParseContext<'c>,
    depth: u32,
    max_depth: u32,
    elements: u32,
    roots: u32,
    records: Vec<Map<String, Value>>,
}

impl Scan<'_> {
    /// Apply limits and reference policy to a start or self-closing element.
    fn element(
        &mut self,
        reader: &NsReader<&[u8]>,
        element: &BytesStart<'_>,
    ) -> Result<(), IntakeError> {
        let limits = self.ctx.limits;
        let depth = self.depth + 1;
        if depth > limits.max_xml_nesting_depth {
            return Err(limit(
                "XML nesting exceeds max_xml_nesting_depth",
                "max_xml_nesting_depth",
            ));
        }
        self.max_depth = self.max_depth.max(depth);
        self.roots += u32::from(self.depth == 0);
        self.elements += 1;
        if self.elements > limits.max_xml_element_count {
            return Err(limit(
                "XML element count exceeds max_xml_element_count",
                "max_xml_element_count",
            ));
        }
        require_namespace(&reader.resolve_element(element.name()).0)?;

        let mut attributes = 0_u32;
        for attribute in element.attributes() {
            let attribute = attribute.map_err(|err| malformed(&err))?;
            attributes += 1;
            if attributes > limits.max_xml_attribute_count {
                return Err(limit(
                    "XML attribute count exceeds max_xml_attribute_count",
                    "max_xml_attribute_count",
                ));
            }
            let value = attribute.unescape_value().map_err(|err| malformed(&err))?;
            // A namespace URI is an identifier and is never retrieved.
            if attribute.key.as_namespace_binding().is_some() {
                continue;
            }
            require_namespace(&reader.resolve_attribute(attribute.key).0)?;
            let local = attribute.key.local_name();
            let value = value.trim_start().to_ascii_lowercase();
            if matches!(
                local.as_ref(),
                b"schemaLocation" | b"noNamespaceSchemaLocation"
            ) || ["http://", "https://", "file://"]
                .iter()
                .any(|scheme| value.starts_with(scheme))
            {
                return Err(policy(
                    XmlPolicyClass::UnsafeExternalReference,
                    format!(
                        "external reference in attribute {}",
                        String::from_utf8_lossy(attribute.key.as_ref())
                    ),
                ));
            }
        }

        if self.records.len() < MAX_PROJECTED_ELEMENTS {
            let name = String::from_utf8_lossy(element.name().as_ref()).into_owned();
            self.ctx.account_memory(name.len() as u64, "xml_record")?;
            self.records.push(Map::from_iter([
                ("element".to_string(), Value::String(name)),
                ("depth".to_string(), json!(depth)),
            ]));
        }
        Ok(())
    }

    fn text_node(&self, len: usize) -> Result<(), IntakeError> {
        if len > self.ctx.limits.max_xml_text_node_size as usize {
            return Err(limit(
                "XML text node exceeds max_xml_text_node_size",
                "max_xml_text_node_size",
            ));
        }
        Ok(())
    }
}

fn require_namespace(resolved: &ResolveResult<'_>) -> Result<(), IntakeError> {
    if let ResolveResult::Unknown(prefix) = resolved {
        return Err(malformed(&format!(
            "undeclared namespace prefix {}",
            String::from_utf8_lossy(prefix)
        )));
    }
    Ok(())
}

/// Content is validated as UTF-8, so a declaration of anything else is a mismatch.
fn check_encoding(declaration: &BytesDecl<'_>) -> Result<(), IntakeError> {
    let Some(encoding) = declaration.encoding() else {
        return Ok(());
    };
    let encoding = encoding.map_err(|err| malformed(&err))?;
    if encoding.eq_ignore_ascii_case(b"utf-8") || encoding.eq_ignore_ascii_case(b"us-ascii") {
        Ok(())
    } else {
        Err(IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            format!(
                "unsupported XML encoding declaration: {}",
                String::from_utf8_lossy(&encoding)
            ),
        ))
    }
}

fn check_doctype(doctype: &[u8]) -> Result<(), IntakeError> {
    let body = String::from_utf8_lossy(doctype).to_ascii_lowercase();
    if body.contains("<!entity") {
        return Err(policy(
            XmlPolicyClass::ExternalEntityPolicyViolation,
            "ENTITY declaration rejected",
        ));
    }
    if body
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == "system" || word == "public")
    {
        return Err(policy(
            XmlPolicyClass::ExternalDtdPolicyViolation,
            "external DTD retrieval disabled",
        ));
    }
    Ok(())
}

fn preflight_xml_policy(text: &str) -> Result<(), IntakeError> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("<!entity") {
        return Err(policy(
            XmlPolicyClass::ExternalEntityPolicyViolation,
            "ENTITY declaration rejected",
        ));
    }
    if lower.contains("http://www.w3.org/2001/xinclude")
        || lower.contains("<xi:include")
        || lower.contains("<?xml-stylesheet")
    {
        return Err(policy(
            XmlPolicyClass::UnsafeExternalReference,
            "XInclude or external stylesheet reference rejected",
        ));
    }
    Ok(())
}

fn not_utf8() -> IntakeError {
    IntakeError::quarantine(
        QuarantineReason::InvalidEncoding,
        "XML content is not valid UTF-8",
    )
}

fn malformed(detail: &dyn std::fmt::Display) -> IntakeError {
    policy(
        XmlPolicyClass::MalformedXml,
        format!("malformed XML: {detail}"),
    )
}

fn limit(detail: &str, rule: &str) -> IntakeError {
    IntakeError::quarantine_rule(
        XmlPolicyClass::ParserResourceLimit.to_reason(),
        detail,
        rule,
    )
}

fn policy(class: XmlPolicyClass, detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(class.to_reason(), detail)
}
