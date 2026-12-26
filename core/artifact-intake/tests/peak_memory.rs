//! Hostile files must not make the process use much more memory than `max_memory_bytes`.
//!
//! One test, because peak memory is measured for the whole process.
#![cfg(target_os = "linux")]

mod support;

use hideeyesaw_artifact_intake::{IntakeState, QuarantineReason as Reason};
use support::{raw_evtx, Lab};

const MIB: u64 = 1 << 20;
const LIMIT: u64 = 64 * MIB;
/// Room for the test's own fixtures, code, and allocator slack.
const SLACK: u64 = 48 * MIB;

fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

/// An array of arrays that repeats `item`, staying under the array-length limit.
fn json_of(item: &str, count: usize) -> Vec<u8> {
    let row = format!("[{}]", vec![item; 50_000].join(","));
    format!("[{}]", vec![row; count / 50_000].join(",")).into_bytes()
}

/// A template that opens many elements with one long name, then expands itself again.
fn self_nesting_evtx() -> Vec<u8> {
    const NAME_CHARS: u16 = 16_000;
    const ELEMENTS: usize = 2_800;
    // Offsets are relative to the chunk: its header, then the record header, then ten bytes.
    let definition: u32 = 512 + 24 + 14;
    let name = definition + 24 + 4 + 11;
    let open = [&[0x01, 0xff, 0xff, 0, 0, 0, 0][..], &name.to_le_bytes()].concat();
    let instance = [
        &[0x0c, 1, 1, 0, 0, 0][..],
        &definition.to_le_bytes(),
        &[0; 4],
    ]
    .concat();

    let mut body = vec![0x0f, 1, 1, 0];
    body.extend(&open);
    body.extend([0; 6]);
    body.extend(NAME_CHARS.to_le_bytes());
    body.extend(
        "\u{4e00}"
            .repeat(NAME_CHARS.into())
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    body.extend([0, 0]);
    body.extend(open.repeat(ELEMENTS - 1));
    body.extend(instance);
    body.push(0);

    let mut xml = vec![0x0f, 1, 1, 0, 0x0c, 1, 1, 0, 0, 0];
    xml.extend(definition.to_le_bytes());
    xml.extend([0; 20]);
    xml.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
    xml.extend(body);
    xml.extend([0; 5]);
    raw_evtx(&xml)
}

#[test]
fn hostile_files_stay_near_the_memory_limit() {
    let mut lab = Lab::new();
    lab.cfg.limits.max_memory_bytes = LIMIT;

    // Small on disk, large once decoded. The record is kept without its System fields.
    let bundle = lab.file("deep.evtx", self_nesting_evtx());
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(bundle.manifest.format_metadata["undecoded_record_count"], 1);
    assert_eq!(
        bundle.records[0]["decode_error"],
        "binary XML nesting limit reached"
    );
    assert!(peak() < LIMIT + SLACK, "EVTX: {} MiB", peak() / MIB);

    let mut lab = Lab::new();
    lab.cfg.limits.max_memory_bytes = LIMIT;
    for item in [r#"{"":0}"#, "[0]", r#""a""#, "0"] {
        let bundle = lab.file("tiny.json", json_of(item, 2_000_000));
        lab.assert_refused(
            &bundle,
            Reason::MemoryLimitExceeded,
            Some("max_memory_bytes"),
        );
        assert!(peak() < LIMIT + SLACK, "{item}: {} MiB", peak() / MIB);
    }
}
