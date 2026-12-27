//! Script blocks assembled from invented records.

use std::time::Duration;

use tripwarden_core::Timestamp;
use tripwarden_win::event_log::LogRecord;
use tripwarden_win::powershell::{MAX_TEXT_BYTES, ScriptAssembler, ScriptBlock};

fn part(id: &str, number: u32, total: u32, text: &str) -> LogRecord {
    let fields = [
        ("MessageNumber", number.to_string()),
        ("MessageTotal", total.to_string()),
        ("ScriptBlockText", text.to_owned()),
        ("ScriptBlockId", id.to_owned()),
        ("Path", String::new()),
    ];
    LogRecord {
        id: 4104,
        record: u64::from(number),
        at: Timestamp(i64::from(number) * 10),
        pid: 77,
        fields: fields.map(|(n, v)| (n.to_owned(), v)).into(),
    }
}

fn at(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn push(a: &mut ScriptAssembler, record: &LogRecord, ms: u64) -> Vec<ScriptBlock> {
    let mut out = Vec::new();
    a.push(record, at(ms), &mut out);
    out
}

fn expire(a: &mut ScriptAssembler, ms: u64) -> Vec<ScriptBlock> {
    let mut out = Vec::new();
    a.expire(at(ms), &mut out);
    out
}

fn texts(blocks: &[ScriptBlock]) -> Vec<(&str, bool)> {
    blocks
        .iter()
        .map(|b| (b.text.as_str(), b.truncated))
        .collect()
}

#[test]
fn a_single_part_is_delivered_at_once() {
    let mut a = ScriptAssembler::default();
    let out = push(&mut a, &part("x", 1, 1, "abc"), 0);
    assert_eq!(texts(&out), [("abc", false)]);
    assert_eq!((out[0].pid, out[0].at), (77, Timestamp(10)));
}

#[test]
fn parts_are_joined_in_order_however_they_arrive() {
    let mut a = ScriptAssembler::default();
    assert!(push(&mut a, &part("x", 3, 3, "c"), 0).is_empty());
    assert!(push(&mut a, &part("x", 1, 3, "a"), 1).is_empty());
    assert!(push(&mut a, &part("x", 1, 3, "a"), 2).is_empty());
    assert!(push(&mut a, &part("y", 1, 2, "other"), 2).is_empty());
    let out = push(&mut a, &part("x", 2, 3, "b"), 3);
    assert_eq!(texts(&out), [("abc", false)]);
    // The block has the earliest time of its parts.
    assert_eq!(out[0].at, Timestamp(10));
    // A part repeated after delivery starts nothing.
    assert!(push(&mut a, &part("x", 2, 3, "b"), 4).is_empty());
    assert_eq!(texts(&expire(&mut a, 60_000)), [("other", true)]);
}

#[test]
fn a_missing_part_is_waited_for_five_seconds_after_the_last_one() {
    let mut a = ScriptAssembler::default();
    push(&mut a, &part("x", 1, 3, "a"), 0);
    push(&mut a, &part("x", 3, 3, "c"), 2_000);
    // A duplicate does not make the block wait longer.
    push(&mut a, &part("x", 3, 3, "c"), 6_000);
    assert!(expire(&mut a, 6_999).is_empty());
    assert_eq!(texts(&expire(&mut a, 7_000)), [("ac", true)]);
    assert!(expire(&mut a, 60_000).is_empty());
}

#[test]
fn a_block_delivered_early_is_not_delivered_again() {
    let mut a = ScriptAssembler::default();
    assert!(push(&mut a, &part("x", 1, 2, "a"), 0).is_empty());
    assert_eq!(texts(&expire(&mut a, 5_000)), [("a", true)]);
    assert!(push(&mut a, &part("x", 2, 2, "b"), 6_000).is_empty());
    assert!(expire(&mut a, 60_000).is_empty());
}

#[test]
fn text_is_cut_at_a_character_boundary() {
    // Three bytes each: the limit falls inside a character.
    let big = "€".repeat(MAX_TEXT_BYTES / 3 + 10);
    let kept = "€".repeat(MAX_TEXT_BYTES / 3);
    let mut a = ScriptAssembler::default();
    let out = push(&mut a, &part("x", 1, 1, &big), 0);
    assert_eq!(texts(&out), [(kept.as_str(), true)]);
    // The same across parts, in any order: the start of the script is what stays.
    push(&mut a, &part("y", 3, 3, "tail"), 0);
    push(&mut a, &part("y", 2, 3, &big), 0);
    let out = push(&mut a, &part("y", 1, 3, "ab"), 0);
    assert!(out[0].truncated && out[0].text.starts_with("ab€"));
    assert!(out[0].text.len() <= MAX_TEXT_BYTES && out[0].text.ends_with('€'));
}

#[test]
fn hostile_totals_and_ids_stay_bounded() {
    let mut a = ScriptAssembler::default();
    assert!(push(&mut a, &part("huge", 1, u32::MAX, "a"), 0).is_empty());
    assert!(push(&mut a, &part("huge", u32::MAX, u32::MAX, "z"), 0).is_empty());
    assert_eq!(texts(&expire(&mut a, 5_000)), [("a", true)]);

    let block = "b".repeat(MAX_TEXT_BYTES);
    let mut delivered = 0;
    for n in 0..5_000 {
        let out = push(&mut a, &part(&format!("id{n}"), 1, 2, &block), 10_000);
        assert!(out.iter().all(|b| b.truncated));
        delivered += out.len();
    }
    let left = expire(&mut a, 60_000).len();
    // Nothing is dropped without a word, and only a few megabytes were held.
    assert_eq!(delivered + left, 5_000);
    assert!(left * MAX_TEXT_BYTES <= 8 * 1024 * 1024, "{left}");

    let mut early = 0;
    for n in 0..5_000 {
        early += push(&mut a, &part(&format!("e{n}"), 1, 2, ""), 70_000).len();
    }
    let left = expire(&mut a, 90_000).len();
    assert!(early + left == 5_000 && left <= 256, "{left}");
}

#[test]
fn records_that_make_no_sense_are_ignored() {
    let mut a = ScriptAssembler::default();
    let long = "i".repeat(1000);
    let mut wrong_event = part("x", 1, 1, "a");
    wrong_event.id = 4103;
    let mut no_text = part("x", 1, 1, "a");
    no_text.fields.retain(|(n, _)| n != "ScriptBlockText");
    for record in [
        wrong_event,
        no_text,
        part("x", 0, 1, "a"),
        part("x", 2, 1, "a"),
        part("x", 1, 0, "a"),
        part("", 1, 1, "a"),
        part(&long, 1, 1, "a"),
    ] {
        assert!(push(&mut a, &record, 0).is_empty());
    }
    assert!(expire(&mut a, 60_000).is_empty());
}

#[test]
fn debug_output_has_no_script_text() {
    let mut a = ScriptAssembler::default();
    let out = push(&mut a, &part("x", 1, 1, "SECRET"), 0);
    assert!(!format!("{out:?}").contains("SECRET"));
}
