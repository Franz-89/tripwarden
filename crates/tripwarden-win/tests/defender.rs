//! Detections from invented records, and Defender on the real system.

use tripwarden_core::{EventKind, Timestamp};
use tripwarden_win::defender::{SeenDetections, detection};
use tripwarden_win::event_log::LogRecord;

fn record(id: u32, fields: &[(&str, &str)]) -> LogRecord {
    LogRecord {
        id,
        record: 1,
        at: Timestamp(0),
        pid: 4,
        fields: fields
            .iter()
            .map(|&(n, v)| (n.to_owned(), v.to_owned()))
            .collect(),
    }
}

fn found(path: &str) -> Option<String> {
    let fields = [
        ("Detection ID", "{AB}"),
        ("Threat Name", "Test:Win32/Invented"),
        ("Path", path),
    ];
    match detection(&record(1116, &fields)) {
        Some((_, EventKind::DefenderDetection { target, .. })) => target,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_detection_has_its_id_threat_and_file() {
    for id in [1116, 1117] {
        let fields = [
            ("Detection ID", "{ab-12}"),
            ("Threat Name", "Test:Win32/Invented"),
            ("Path", r"file:_C:\Temp\a.exe"),
        ];
        assert_eq!(
            detection(&record(id, &fields)),
            Some((
                "{AB-12}".to_owned(),
                EventKind::DefenderDetection {
                    threat: "Test:Win32/Invented".to_owned(),
                    target: Some(r"C:\Temp\a.exe".to_owned()),
                }
            ))
        );
    }
}

#[test]
fn other_records_and_missing_fields_are_not_detections() {
    let full = [("Detection ID", "{A}"), ("Threat Name", "T")];
    assert!(detection(&record(1116, &full)).is_some());
    for id in [5001, 5007, 1118] {
        assert!(detection(&record(id, &full)).is_none());
    }
    let long = "a".repeat(1000);
    for fields in [
        vec![("Threat Name", "T")],
        vec![("Detection ID", "{A}")],
        vec![("Detection ID", ""), ("Threat Name", "T")],
        vec![("Detection ID", "{A}"), ("Threat Name", "")],
        vec![("Detection ID", long.as_str()), ("Threat Name", "T")],
    ] {
        assert!(detection(&record(1116, &fields)).is_none(), "{fields:?}");
    }
}

#[test]
fn the_first_file_is_the_target() {
    for (path, expected) in [
        (
            r"file:_C:\a.exe; process:_pid:12,ProcessStart:1",
            r"C:\a.exe",
        ),
        (
            r"process:_pid:12,ProcessStart:1; file:_C:\b.exe;file:_C:\c.exe",
            r"C:\b.exe",
        ),
        (
            r"containerfile:_C:\a.zip; file:_C:\a.zip->in/x.exe",
            r"C:\a.zip",
        ),
        (r"file:_C:\a.zip->(Zip)->x.exe", r"C:\a.zip"),
        (
            r"webfile:_C:\d\a.exe|https://invented.test/a;b|pid:1",
            r"C:\d\a.exe",
        ),
        (r"regkey:_HKLM\X\Run; file:_D:\a b\a.exe", r"D:\a b\a.exe"),
        (r"file:_\\server\share\a.exe", r"\\server\share\a.exe"),
        (r"file:_\\?\C:\a.exe", r"\\?\C:\a.exe"),
        // A semicolon that belongs to the name.
        (r"file:_C:\a;b.exe", r"C:\a;b.exe"),
        (r"file:_C:\a; b.exe; process:_pid:1", r"C:\a; b.exe"),
        (r"file:_C:\a.txt:stream", r"C:\a.txt:stream"),
        // An entry that cannot be used does not hide the next one.
        (r"file:_relative.exe; file:_C:\b.exe", r"C:\b.exe"),
        (
            r"file:_C:\a.exe; C:\x.exe; webfile:_D:\b.exe|u",
            r"D:\b.exe",
        ),
    ] {
        assert_eq!(found(path).as_deref(), Some(expected), "{path}");
    }
}

#[test]
fn no_target_rather_than_a_wrong_one() {
    for path in [
        "",
        r"C:\a.exe",
        r"CmdLine:_C:\Windows\System32\cmd.exe /c x",
        r"CmdLine:_cmd /c x; file:_C:\not-a-detection.exe",
        r"amsi:_C:\s.ps1; file:_C:\x.exe",
        r"process:_C:\a.exe",
        r"regkey:_HKLM\X",
        "file:_",
        "file:_relative.exe",
        "file:_pid:4",
        r"file:_C:\a.exe; C:\b.exe",
        r"file:_C:\a*.exe",
        "file:_C:\\a\nb.exe",
    ] {
        assert_eq!(found(path), None, "{path}");
    }
}

#[test]
fn a_detection_is_seen_only_once_it_was_accepted() {
    let mut seen = SeenDetections::with_capacity(2);
    let mut asked = 0;
    let mut report = |accepted| {
        seen.once("a", || {
            asked += 1;
            accepted
        });
    };
    report(false);
    report(true);
    report(true);
    assert_eq!(asked, 2);
}

#[test]
fn an_id_is_new_once_and_the_memory_is_bounded() {
    let mut seen = SeenDetections::with_capacity(2);
    assert!(seen.insert("a"));
    assert!(!seen.insert("a"));
    assert!(seen.insert("b"));
    assert!(seen.insert("c"));
    // "a" was forgotten to make room.
    assert!(!seen.insert("c") && !seen.insert("b"));
    assert!(seen.insert("a"));
}

#[cfg(windows)]
mod system {
    use tripwarden_win::defender::{defender_state, read_exclusions};

    #[test]
    fn the_security_center_answers_or_not_in_time() {
        let start = std::time::Instant::now();
        let _ = defender_state();
        assert!(start.elapsed() < std::time::Duration::from_secs(15));
    }

    #[test]
    #[ignore = "needs administrator rights"]
    fn exclusions_can_be_read() {
        assert!(read_exclusions().is_ok());
    }
}
