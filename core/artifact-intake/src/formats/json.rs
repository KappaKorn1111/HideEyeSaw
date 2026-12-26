//! Safe JSON intake with depth, size, and duplicate-key protections.
//!
//! Limits are enforced while the document is being deserialized, so an oversized
//! structure is refused before it has been built in memory.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{note_projection, ParseContext, ParseOutcome, MAX_PROJECTED_RECORDS};
use crate::manifest::{mark_inferred, IntakeManifest};
use crate::types::ValidationStatus;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Number, Value};
use std::cell::{Cell, RefCell};

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
/// Duplicate-key locations listed individually before only the total is reported.
const MAX_LISTED_DUPLICATES: usize = 100;
/// Values deserialized between deadline checks.
const TIMEOUT_CHECK_INTERVAL: u64 = 1_024;

/// Parse JSON bytes under resource limits.
///
/// Duplicate keys are detected and recorded as warnings (never silently discarded).
/// Values are never interpreted as commands or followed as URLs.
///
/// # Errors
/// Returns quarantine errors for malformed or limit-exceeding JSON.
pub fn parse_json(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    ctx.check_timeout()?;
    let body = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    if body.len() != bytes.len() {
        manifest
            .format_metadata
            .insert("byte_order_mark".into(), json!("utf-8"));
    }
    let text = std::str::from_utf8(body).map_err(|_| {
        IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "JSON content is not valid UTF-8",
        )
    })?;

    let guard = Guard::new(ctx);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = Seed { guard: &guard }
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value))
        .map_err(|err| guard.explain(&err))?;

    let mut warnings = Vec::new();
    let duplicates = guard.duplicates.into_inner();
    let duplicate_count = guard.duplicate_count.get();
    for path in &duplicates {
        warnings.push(format!(
            "duplicate JSON key; the last value was retained: {path}"
        ));
    }
    if duplicate_count > 0 {
        manifest
            .format_metadata
            .insert("duplicate_key_count".into(), json!(duplicate_count));
        manifest.format_metadata.insert(
            "duplicate_key_behavior".into(),
            json!("last value retained; every location counted"),
        );
        mark_inferred(&mut manifest.format_metadata, "duplicate_key_behavior");
    }

    let mut records = Vec::new();
    let mut total = 1_u64;
    match value {
        Value::Object(map) => {
            manifest
                .format_metadata
                .insert("root_kind".into(), json!("object"));
            manifest
                .format_metadata
                .insert("root_key_count".into(), json!(map.len()));
            records.push(map);
        }
        Value::Array(items) => {
            manifest
                .format_metadata
                .insert("root_kind".into(), json!("array"));
            manifest
                .format_metadata
                .insert("root_array_length".into(), json!(items.len()));
            total = items.len() as u64;
            for (index, item) in items.into_iter().take(MAX_PROJECTED_RECORDS).enumerate() {
                records.push(match item {
                    Value::Object(map) => map,
                    other => Map::from_iter([
                        ("index".to_string(), json!(index)),
                        ("value".to_string(), other),
                    ]),
                });
            }
        }
        _ => {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedJson,
                "JSON root must be an object or array",
            ));
        }
    }
    note_projection(&mut manifest, records.len(), total);

    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    Ok(ParseOutcome {
        manifest,
        records,
        warnings,
    })
}

/// Shared state for one document; interior mutability because serde visitors are
/// consumed by value.
struct Guard<'c> {
    ctx: &'c ParseContext<'c>,
    path: RefCell<Vec<String>>,
    duplicates: RefCell<Vec<String>>,
    duplicate_count: Cell<u64>,
    visited: Cell<u64>,
    /// Structured error behind a serde error raised by a limit.
    failure: RefCell<Option<IntakeError>>,
}

impl<'c> Guard<'c> {
    fn new(ctx: &'c ParseContext<'c>) -> Self {
        Self {
            ctx,
            path: RefCell::default(),
            duplicates: RefCell::default(),
            duplicate_count: Cell::new(0),
            visited: Cell::new(0),
            failure: RefCell::default(),
        }
    }

    fn check<E: serde::de::Error>(&self, result: Result<(), IntakeError>) -> Result<(), E> {
        result.map_err(|err| {
            let message = err.to_string();
            *self.failure.borrow_mut() = Some(err);
            E::custom(message)
        })
    }

    fn value<E: serde::de::Error>(&self) -> Result<(), E> {
        let visited = self.visited.get() + 1;
        self.visited.set(visited);
        if visited % TIMEOUT_CHECK_INTERVAL == 0 {
            self.check(self.ctx.check_timeout())?;
        }
        self.check(
            self.ctx
                .account_memory(size_of::<Value>() as u64, "json_value"),
        )
    }

    fn string<E: serde::de::Error>(&self, text: &str) -> Result<(), E> {
        if text.len() > self.ctx.limits.max_json_string_length as usize {
            return self.check(Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                "JSON string exceeds max_json_string_length",
                "max_json_string_length",
            )));
        }
        self.check(self.ctx.account_memory(text.len() as u64, "json_string"))
    }

    fn enter<E: serde::de::Error>(&self) -> Result<(), E> {
        if self.path.borrow().len() >= self.ctx.limits.max_json_nesting_depth as usize {
            return self.check(Err(IntakeError::quarantine_rule(
                QuarantineReason::RecursionLimitExceeded,
                "JSON nesting exceeds max_json_nesting_depth",
                "max_json_nesting_depth",
            )));
        }
        self.path.borrow_mut().push(String::new());
        Ok(())
    }

    fn leave(&self) {
        self.path.borrow_mut().pop();
    }

    fn at(&self, segment: String) {
        if let Some(last) = self.path.borrow_mut().last_mut() {
            *last = segment;
        }
    }

    fn duplicate(&self) {
        self.duplicate_count.set(self.duplicate_count.get() + 1);
        let mut listed = self.duplicates.borrow_mut();
        if listed.len() < MAX_LISTED_DUPLICATES {
            let path: String = self.path.borrow().join("/").chars().take(512).collect();
            listed.push(format!("/{path}"));
        }
    }

    fn explain(&self, err: &serde_json::Error) -> IntakeError {
        if let Some(failure) = self.failure.borrow_mut().take() {
            return failure;
        }
        let message = err.to_string();
        // serde_json's own ceiling (128) applies when the configured one is higher.
        if message.starts_with("recursion limit exceeded") {
            return IntakeError::quarantine(QuarantineReason::RecursionLimitExceeded, message);
        }
        IntakeError::quarantine(
            QuarantineReason::MalformedJson,
            format!("malformed JSON: {message}"),
        )
    }
}

#[derive(Clone, Copy)]
struct Seed<'g, 'c> {
    guard: &'g Guard<'c>,
}

impl<'de> DeserializeSeed<'de> for Seed<'_, '_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.guard.value()?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_, '_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        self.guard.string(value)?;
        Ok(Value::String(value.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        self.guard.enter()?;
        let mut items = Vec::new();
        self.guard.at("0".into());
        while let Some(item) = access.next_element_seed(self)? {
            if items.len() >= self.guard.ctx.limits.max_json_array_length as usize {
                self.guard
                    .check::<A::Error>(Err(IntakeError::quarantine_rule(
                        QuarantineReason::EntryLimitExceeded,
                        "JSON array exceeds max_json_array_length",
                        "max_json_array_length",
                    )))?;
            }
            items.push(item);
            self.guard.at(items.len().to_string());
        }
        self.guard.leave();
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        self.guard.enter()?;
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            self.guard.string::<A::Error>(&key)?;
            self.guard.at(key.clone());
            if map.contains_key(&key) {
                self.guard.duplicate();
            } else if map.len() >= self.guard.ctx.limits.max_json_object_key_count as usize {
                self.guard
                    .check::<A::Error>(Err(IntakeError::quarantine_rule(
                        QuarantineReason::EntryLimitExceeded,
                        "JSON object exceeds max_json_object_key_count",
                        "max_json_object_key_count",
                    )))?;
            }
            let value = access.next_value_seed(self)?;
            map.insert(key, value);
        }
        self.guard.leave();
        Ok(Value::Object(map))
    }
}
