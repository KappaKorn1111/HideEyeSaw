//! Every resource limit at its exact boundary: the limit value passes, one more is refused.

mod support;

use hideeyesaw_artifact_intake::guard::JobSlot;
use hideeyesaw_artifact_intake::{IntakeLimits, IntakeState, QuarantineReason as Reason};
use support::{deflated_zeros, evtx_of, with_zip64_end, zip_of, Event, Lab, Member};

type Set = fn(&mut IntakeLimits, u32);

fn boundary(
    rule: &str,
    reason: Reason,
    set: Set,
    max: u32,
    name: &str,
    make: impl Fn(u32) -> Vec<u8>,
) {
    let mut lab = Lab::new();
    set(&mut lab.cfg.limits, max);
    let over = lab.file(name, make(max + 1));
    lab.assert_refused(&over, reason, Some(rule));
    let at = make(max);
    let bundle = lab.file(name, &at);
    lab.assert_accepted(&bundle, &at);
}

fn tree_boundary(rule: &str, reason: Reason, set: Set, max: u32, make: impl Fn(&Lab, u32)) {
    for (n, passes) in [(max, true), (max + 1, false)] {
        let mut lab = Lab::new();
        set(&mut lab.cfg.limits, max);
        make(&lab, n);
        let bundle = lab.tree();
        if passes {
            assert_eq!(
                bundle.result.lifecycle_state,
                IntakeState::Accepted,
                "{rule}: {:?}",
                bundle.result.errors
            );
        } else {
            // Limits on the tree are checked before any child is stored.
            lab.assert_refused(&bundle, reason, Some(rule));
        }
    }
}

fn repeat(text: &str, n: u32) -> String {
    text.repeat(n as usize)
}

fn padded_json(n: u32) -> Vec<u8> {
    format!("{{}}{}", repeat(" ", n - 2)).into_bytes()
}

fn json_list(n: u32) -> Vec<u8> {
    format!("[{}]", vec!["1"; n as usize].join(",")).into_bytes()
}

fn members(n: u32) -> Vec<u8> {
    let list: Vec<_> = (0..n)
        .map(|i| Member::stored(format!("m{i}"), "x"))
        .collect();
    zip_of(&list)
}

fn csv(columns: u32, rows: u32) -> Vec<u8> {
    let row = vec!["x"; columns as usize].join(",") + "\n";
    repeat(&row, rows).into_bytes()
}

#[test]
fn size_limits() {
    let size = Reason::SizeLimitExceeded;
    boundary(
        "max_file_size_bytes",
        size,
        |l, n| l.max_file_size_bytes = n.into(),
        100,
        "a.json",
        padded_json,
    );
    boundary(
        "max_total_intake_size_bytes",
        size,
        |l, n| l.max_total_intake_size_bytes = n.into(),
        100,
        "a.json",
        padded_json,
    );
    tree_boundary(
        "max_total_intake_size_bytes",
        size,
        |l, n| l.max_total_intake_size_bytes = n.into(),
        50,
        |lab, n| {
            lab.write("a.json", padded_json(20));
            lab.write("b.json", padded_json(n - 20));
        },
    );
}

#[test]
fn oversized_directory_child_is_refused_on_its_own() {
    let mut lab = Lab::new();
    lab.cfg.limits.max_file_size_bytes = 10;
    lab.write("at.json", padded_json(10));
    lab.write("over.json", padded_json(11));
    let bundle = lab.tree();
    let over = &bundle.manifest.child_entries[1];
    assert_eq!(over.triggered_limit.as_deref(), Some("max_file_size_bytes"));
    assert_eq!(over.member_sha256, None);
    assert_eq!(lab.stored_count(), 1);
}

#[test]
fn json_limits() {
    boundary(
        "max_json_nesting_depth",
        Reason::RecursionLimitExceeded,
        |l, n| l.max_json_nesting_depth = n,
        5,
        "a.json",
        |n| (repeat("[", n) + &repeat("]", n)).into_bytes(),
    );
    boundary(
        "max_json_object_key_count",
        Reason::EntryLimitExceeded,
        |l, n| l.max_json_object_key_count = n,
        5,
        "a.json",
        |n| {
            let keys: Vec<_> = (0..n).map(|i| format!("\"k{i}\":1")).collect();
            format!("{{{}}}", keys.join(",")).into_bytes()
        },
    );
    boundary(
        "max_json_array_length",
        Reason::EntryLimitExceeded,
        |l, n| l.max_json_array_length = n,
        5,
        "a.json",
        json_list,
    );
    for shape in [r#"{"a":"@"}"#, r#"{"@":1}"#] {
        boundary(
            "max_json_string_length",
            Reason::SizeLimitExceeded,
            |l, n| l.max_json_string_length = n,
            20,
            "a.json",
            |n| shape.replace('@', &repeat("x", n)).into_bytes(),
        );
    }
}

#[test]
fn xml_limits() {
    let reason = Reason::ParserResourceLimit;
    boundary(
        "max_xml_nesting_depth",
        reason,
        |l, n| l.max_xml_nesting_depth = n,
        5,
        "a.xml",
        |n| (repeat("<a>", n) + &repeat("</a>", n)).into_bytes(),
    );
    boundary(
        "max_xml_element_count",
        reason,
        |l, n| l.max_xml_element_count = n,
        5,
        "a.xml",
        |n| format!("<r>{}</r>", repeat("<a/>", n - 1)).into_bytes(),
    );
    boundary(
        "max_xml_attribute_count",
        reason,
        |l, n| l.max_xml_attribute_count = n,
        5,
        "a.xml",
        |n| {
            let names: Vec<_> = (0..n).map(|i| format!("a{i}=\"1\"")).collect();
            format!("<r {}/>", names.join(" ")).into_bytes()
        },
    );
    for (open, close) in [("", ""), ("<![CDATA[", "]]>")] {
        boundary(
            "max_xml_text_node_size",
            reason,
            |l, n| l.max_xml_text_node_size = n,
            20,
            "a.xml",
            |n| format!("<r>{open}{}{close}</r>", repeat("x", n)).into_bytes(),
        );
    }
}

#[test]
fn csv_limits() {
    let entries = Reason::EntryLimitExceeded;
    // The header is not a data row.
    boundary(
        "max_csv_row_count",
        entries,
        |l, n| l.max_csv_row_count = n,
        5,
        "a.csv",
        |n| csv(2, n + 1),
    );
    boundary(
        "max_csv_column_count",
        entries,
        |l, n| l.max_csv_column_count = n,
        5,
        "a.csv",
        |n| csv(n, 2),
    );
    boundary(
        "max_csv_field_length",
        Reason::SizeLimitExceeded,
        |l, n| l.max_csv_field_length = n,
        20,
        "a.csv",
        |n| format!("a,b\n\"{}\",1\n", repeat("x", n)).into_bytes(),
    );
}

#[test]
fn evtx_limits() {
    boundary(
        "max_evtx_record_count",
        Reason::EntryLimitExceeded,
        |l, n| l.max_evtx_record_count = n,
        5,
        "a.evtx",
        |n| evtx_of(&(1..=u64::from(n)).map(Event::new).collect::<Vec<_>>()),
    );
}

#[test]
fn zip_limits() {
    let (size, entries) = (Reason::SizeLimitExceeded, Reason::EntryLimitExceeded);
    let one = |n: u32| zip_of(&[Member::stored("m", repeat("x", n))]);
    let empty = u32::try_from(one(0).len()).unwrap();
    boundary(
        "max_zip_archive_size_bytes",
        size,
        |l, n| l.max_zip_archive_size_bytes = n.into(),
        empty + 20,
        "a.zip",
        |n| one(n - empty),
    );
    boundary(
        "max_zip_entry_count",
        entries,
        |l, n| l.max_zip_entry_count = n,
        5,
        "a.zip",
        members,
    );
    boundary(
        "max_zip_entry_count",
        entries,
        |l, n| l.max_zip_entry_count = n,
        5,
        "a.zip",
        |n| with_zip64_end(&members(n), n.into()),
    );
    boundary(
        "max_manifest_entry_count",
        entries,
        |l, n| l.max_manifest_entry_count = n,
        5,
        "a.zip",
        members,
    );
    boundary(
        "max_zip_entry_uncompressed_bytes",
        size,
        |l, n| l.max_zip_entry_uncompressed_bytes = n.into(),
        20,
        "a.zip",
        one,
    );
    boundary(
        "max_temporary_storage_bytes",
        size,
        |l, n| l.max_temporary_storage_bytes = n.into(),
        20,
        "a.zip",
        one,
    );
    boundary(
        "max_zip_uncompressed_size_bytes",
        size,
        |l, n| l.max_zip_uncompressed_size_bytes = n.into(),
        20,
        "a.zip",
        |n| {
            zip_of(&[
                Member::stored("a", "0123456789"),
                Member::stored("b", repeat("x", n - 10)),
            ])
        },
    );
    boundary(
        "max_zip_path_depth",
        Reason::RecursionLimitExceeded,
        |l, n| l.max_zip_path_depth = n,
        5,
        "a.zip",
        |n| zip_of(&[Member::stored(repeat("d/", n - 1) + "f", "x")]),
    );
}

#[test]
fn zip_compression_ratio_limit() {
    // The compressed size stays the same between two lengths whose ratio straddles a whole number.
    let compressed = |n: usize| {
        let archive = deflated_zeros(n);
        let at = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        u32::from_le_bytes(archive[at + 20..at + 24].try_into().unwrap()) as usize
    };
    let at = (1_000..5_000)
        .find(|n| n % compressed(*n) == 0 && compressed(*n) == compressed(n + 1))
        .unwrap();
    let mut lab = Lab::new();
    lab.cfg.limits.max_zip_compression_ratio = u32::try_from(at / compressed(at)).unwrap();
    let over = lab.file("a.zip", deflated_zeros(at + 1));
    lab.assert_refused(
        &over,
        Reason::CompressionBomb,
        Some("max_zip_compression_ratio"),
    );
    let archive = deflated_zeros(at);
    lab.assert_accepted(&lab.file("a.zip", &archive), &archive);
}

#[test]
fn directory_limits() {
    let entries = Reason::EntryLimitExceeded;
    let files = |lab: &Lab, n: u32| {
        for i in 0..n {
            lab.write(&format!("f{i}.json"), "{}");
        }
    };
    tree_boundary(
        "max_directory_file_count",
        entries,
        |l, n| l.max_directory_file_count = n,
        5,
        files,
    );
    tree_boundary(
        "max_manifest_entry_count",
        entries,
        |l, n| l.max_manifest_entry_count = n,
        5,
        files,
    );
    tree_boundary(
        "max_directory_recursion_depth",
        Reason::RecursionLimitExceeded,
        |l, n| l.max_directory_recursion_depth = n,
        3,
        |lab, n| {
            lab.write(&(repeat("d/", n) + "f.json"), "{}");
        },
    );
}

/// Accounting is deterministic, so there is one exact ceiling at which an input fits.
#[test]
fn memory_limit() {
    for (name, body) in [
        ("a.json", json_list(50)),
        ("a.csv", csv(3, 20)),
        ("a.xml", b"<r><a/><b/></r>".to_vec()),
        ("a.zip", members(5)),
        ("a.evtx", evtx_of(&[Event::new(1), Event::new(2)])),
    ] {
        let attempt = |max: u64| {
            let mut lab = Lab::new();
            lab.cfg.limits.max_memory_bytes = max;
            let bundle = lab.file(name, &body);
            (lab, bundle)
        };
        let (mut fails, mut fits) = (0, 1 << 24);
        while fits - fails > 1 {
            let middle = (fits + fails) / 2;
            if attempt(middle).1.result.lifecycle_state == IntakeState::Accepted {
                fits = middle;
            } else {
                fails = middle;
            }
        }
        assert!(fits > body.len() as u64, "{name} charged only its input");
        let (lab, bundle) = attempt(fails);
        lab.assert_refused(
            &bundle,
            Reason::MemoryLimitExceeded,
            Some("max_memory_bytes"),
        );
        let (lab, bundle) = attempt(fits);
        lab.assert_accepted(&bundle, &body);
    }
}

#[test]
fn processing_time_limit() {
    let mut lab = Lab::new();
    lab.cfg.limits.max_processing_time_seconds = 0;
    let bundle = lab.file("a.json", "{}");
    lab.assert_refused(
        &bundle,
        Reason::ProcessingTimeout,
        Some("max_processing_time_seconds"),
    );
    let bundle = lab.tree();
    lab.assert_refused(
        &bundle,
        Reason::ProcessingTimeout,
        Some("max_processing_time_seconds"),
    );
}

#[test]
fn concurrent_job_limit() {
    let mut lab = Lab::new();
    lab.cfg.limits.max_concurrent_intake_jobs = 2;
    let first = JobSlot::acquire(&lab.cfg.temp_root, 2).unwrap();
    let second = JobSlot::acquire(&lab.cfg.temp_root, 2).unwrap();
    std::fs::write(second.scratch().join("left-by-a-crash"), "x").unwrap();
    let path = lab.write("a.json", "{}");
    let request = lab.request(hideeyesaw_artifact_intake::SourceType::File, &path);
    let busy = lab.run(&request);
    assert_eq!(busy.result.lifecycle_state, IntakeState::Rejected);
    assert_eq!(
        busy.result.triggered_limit.as_deref(),
        Some("max_concurrent_intake_jobs")
    );
    drop((first, second));
    lab.assert_accepted(&lab.run(&request), b"{}");
}

#[test]
fn limits_are_configurable_and_reject_unknown_names() {
    let limits: IntakeLimits = serde_json::from_str(r#"{"max_csv_row_count":7}"#).unwrap();
    assert_eq!(limits.max_csv_row_count, 7);
    assert_eq!(
        limits.max_file_size_bytes,
        IntakeLimits::production().max_file_size_bytes
    );
    assert!(serde_json::from_str::<IntakeLimits>(r#"{"max_csv_rows":7}"#).is_err());
}
