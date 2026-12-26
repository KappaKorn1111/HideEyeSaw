//! Safe JSON intake: limits are enforced while parsing, and duplicate keys are recorded.

use super::{check_file_size, ParseContext, ParseOutcome, RecordLog, WarningLog};
use crate::error::{clip, IntakeError, QuarantineReason};
use crate::manifest::IntakeManifest;
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Number, Value};
use std::cell::{Cell, RefCell};
use std::fmt;

const MAX_DUPLICATES_LISTED: usize = 100;

// Heap use of parsed values on a 64-bit target. Small containers cost far more than their
// text, so charging text alone would let tiny values pass the memory limit many times over.
const VALUE_BYTES: usize = std::mem::size_of::<Value>();
/// Allocator bookkeeping and rounding per allocation.
const ALLOCATION_BYTES: usize = 16;
/// Entries in one `BTreeMap` node, which is allocated whole for the first entry.
const MAP_NODE_ENTRIES: u32 = 11;
const MAP_ENTRY_BYTES: usize = std::mem::size_of::<String>() + VALUE_BYTES;
/// A `Vec` starts with room for four values and doubles from there.
const FIRST_ITEMS: usize = 4;

/// Parse JSON bytes under resource limits.
///
/// Values are never interpreted as commands or followed as URLs.
///
/// # Errors
/// Returns quarantine errors for malformed or limit-exceeding JSON.
pub fn parse_json(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    check_file_size(bytes, ctx.limits)?;
    let mut warnings = WarningLog::default();
    let text = std::str::from_utf8(bytes).map_err(|_| {
        IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "JSON content is not valid UTF-8",
        )
    })?;
    let text = text.strip_prefix('\u{feff}').map_or(text, |rest| {
        warnings.push("UTF-8 byte order mark ignored");
        rest
    });

    let state = State {
        ctx: *ctx,
        failure: RefCell::new(None),
        path: RefCell::new(String::new()),
        duplicates: RefCell::new(Vec::new()),
        duplicate_count: Cell::new(0),
    };
    let mut reader = serde_json::Deserializer::from_str(text);
    let parsed = Node {
        state: &state,
        depth: 0,
    }
    .deserialize(&mut reader)
    .and_then(|value| reader.end().map(|()| value));
    let value = match (parsed, state.failure.take()) {
        (_, Some(failure)) => return Err(failure),
        (Ok(value), None) => value,
        (Err(err), None) if err.to_string().starts_with("recursion limit exceeded") => {
            return Err(depth_error())
        }
        (Err(err), None) => {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedJson,
                format!(
                    "malformed JSON at line {} column {}",
                    err.line(),
                    err.column()
                ),
            ))
        }
    };

    let duplicates = state.duplicates.into_inner();
    let meta = &mut manifest.format_metadata;
    if !duplicates.is_empty() {
        warnings.push(format!(
            "{} duplicate JSON keys; normalized records keep the last value",
            state.duplicate_count.get()
        ));
        meta.insert(
            "duplicate_key_behavior".into(),
            json!("last value kept in normalized records; original preserved"),
        );
        meta.insert(
            "duplicate_key_count".into(),
            json!(state.duplicate_count.get()),
        );
        meta.insert("duplicate_keys".into(), Value::Array(duplicates));
    }

    // Parsing already charged this data, so moving it into records costs nothing more.
    let mut records = RecordLog::new(*ctx);
    match value {
        Value::Object(map) => {
            meta.insert("root_kind".into(), json!("object"));
            meta.insert("root_key_count".into(), json!(map.len()));
            records.push(map, 0)?;
        }
        Value::Array(items) => {
            meta.insert("root_kind".into(), json!("array"));
            meta.insert("root_array_length".into(), json!(items.len()));
            for (index, item) in items.into_iter().enumerate() {
                let record = if let Value::Object(map) = item {
                    map
                } else {
                    Map::from_iter([("index".into(), json!(index)), ("value".into(), item)])
                };
                records.push(record, 0)?;
            }
        }
        _ => {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedInput,
                "unexpected JSON root type; an object or array is required",
            ))
        }
    }
    let records = records.finish(&mut warnings);
    Ok(ParseOutcome {
        manifest,
        records,
        warnings: warnings.finish(),
    })
}

fn depth_error() -> IntakeError {
    IntakeError::quarantine_rule(
        QuarantineReason::RecursionLimitExceeded,
        "JSON nesting exceeds max_json_nesting_depth",
        "max_json_nesting_depth",
    )
}

struct State<'a> {
    ctx: ParseContext<'a>,
    failure: RefCell<Option<IntakeError>>,
    path: RefCell<String>,
    duplicates: RefCell<Vec<Value>>,
    duplicate_count: Cell<u64>,
}

impl State<'_> {
    /// Remember the intake error and stop the parser.
    fn fail<E: Error>(&self, error: IntakeError) -> E {
        self.failure.replace(Some(error));
        E::custom("intake limit")
    }

    fn charge<E: Error>(&self, bytes: usize) -> Result<(), E> {
        self.ctx
            .guard
            .check_time()
            .and_then(|()| self.ctx.guard.charge_memory(bytes as u64))
            .map_err(|err| self.fail(err))
    }

    fn check_string<E: Error>(&self, text: &str) -> Result<(), E> {
        if text.len() > self.ctx.limits.max_json_string_length as usize {
            return Err(self.fail(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                "JSON string exceeds max_json_string_length",
                "max_json_string_length",
            )));
        }
        self.charge(text.len() + ALLOCATION_BYTES)
    }

    /// Charge for the `count`th entry of an object. Later nodes are at least half full.
    fn charge_entry<E: Error>(&self, count: u32) -> Result<(), E> {
        match count {
            1 => self.charge(MAP_NODE_ENTRIES as usize * MAP_ENTRY_BYTES + ALLOCATION_BYTES),
            2..=MAP_NODE_ENTRIES => Ok(()),
            _ => self.charge(2 * MAP_ENTRY_BYTES),
        }
    }

    /// Charge for the `count`th item of an array.
    fn charge_item<E: Error>(&self, count: usize) -> Result<(), E> {
        match count {
            1 => self.charge(FIRST_ITEMS * VALUE_BYTES + ALLOCATION_BYTES),
            2..=FIRST_ITEMS => Ok(()),
            _ => self.charge(2 * VALUE_BYTES),
        }
    }

    fn check_count<E: Error>(&self, count: u32, max: u32, rule: &str) -> Result<(), E> {
        if count > max {
            return Err(self.fail(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                format!("JSON container exceeds {rule}"),
                rule,
            )));
        }
        Ok(())
    }

    fn record_duplicate(&self, conflicting: bool) {
        self.duplicate_count.set(self.duplicate_count.get() + 1);
        let mut listed = self.duplicates.borrow_mut();
        if listed.len() < MAX_DUPLICATES_LISTED {
            listed.push(json!({
                "path": clip(&self.path.borrow()),
                "conflicting_values": conflicting,
            }));
        }
    }
}

struct Node<'s, 'a> {
    state: &'s State<'a>,
    depth: u32,
}

impl Node<'_, '_> {
    fn enter<E: Error>(&self) -> Result<Self, E> {
        if self.depth >= self.state.ctx.limits.max_json_nesting_depth {
            return Err(self.state.fail(depth_error()));
        }
        Ok(Node {
            state: self.state,
            depth: self.depth + 1,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        // The container holding this value was charged for its space.
        self.state.charge(0)?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        self.state.check_string(value)?;
        Ok(Value::String(value.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let limits = self.state.ctx.limits;
        let mut items = Vec::new();
        let base = self.state.path.borrow().len();
        loop {
            self.state
                .path
                .borrow_mut()
                .push_str(&format!("/{}", items.len()));
            let next = seq.next_element_seed(self.enter()?)?;
            self.state.path.borrow_mut().truncate(base);
            let Some(item) = next else {
                return Ok(Value::Array(items));
            };
            items.push(item);
            self.state.charge_item(items.len())?;
            self.state.check_count(
                items.len() as u32,
                limits.max_json_array_length,
                "max_json_array_length",
            )?;
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let limits = self.state.ctx.limits;
        let child_depth = self.enter()?.depth;
        let mut map = Map::new();
        let mut keys = 0_u32;
        let base = self.state.path.borrow().len();
        while let Some(key) = access.next_key::<String>()? {
            self.state.check_string(&key)?;
            keys += 1;
            self.state.check_count(
                keys,
                limits.max_json_object_key_count,
                "max_json_object_key_count",
            )?;
            self.state.charge_entry(keys)?;
            {
                let mut path = self.state.path.borrow_mut();
                path.push('/');
                path.push_str(&key);
            }
            let value = access.next_value_seed(Node {
                state: self.state,
                depth: child_depth,
            })?;
            if let Some(previous) = map.get(&key) {
                self.state.record_duplicate(*previous != value);
            }
            map.insert(key, value);
            self.state.path.borrow_mut().truncate(base);
        }
        Ok(Value::Object(map))
    }
}
