//! Log records parsed from invented XML, and subscriptions on the real system.

use tripwarden_core::Timestamp;
use tripwarden_win::event_log::{LogRecord, parse_record};

const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

fn event(time: &str, body: &str) -> String {
    format!(
        "<Event xmlns='{NS}'><System><Provider Name='Invented'/><EventID Qualifiers='0'>1116</EventID>\
         <TimeCreated SystemTime='{time}'/><EventRecordID>42</EventRecordID><Correlation/>\
         <Execution ProcessID='812' ThreadID='9'/><Channel>Invented/Operational</Channel></System>\
         {body}</Event>"
    )
}

fn parse(body: &str) -> LogRecord {
    parse_record(&event("2026-01-02T03:04:05.1234567Z", body)).expect("a record")
}

fn pairs(record: &LogRecord) -> Vec<(&str, &str)> {
    record
        .fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

#[test]
fn reads_the_system_part() {
    let record = parse("");
    assert_eq!((record.id, record.record, record.pid), (1116, 42, 812));
    assert_eq!(record.at, Timestamp(1_767_323_045_123));
    assert!(record.fields.is_empty());
}

#[test]
fn reads_times_with_up_to_nine_decimals() {
    for (time, expected) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01.5Z", 1_500),
        ("1969-12-31T23:59:59.000Z", -1_000),
        ("2024-02-29T12:00:00.987654321Z", 1_709_208_000_987),
        ("2026-01-02T03:04:05.1234567Z", 1_767_323_045_123),
    ] {
        let record = parse_record(&event(time, "")).expect(time);
        assert_eq!(record.at, Timestamp(expected), "{time}");
    }
    for time in [
        "",
        "2026-01-02",
        "2026-01-02T03:04:05",
        "2026-01-02T03:04:05+01:00",
        "2026-13-02T03:04:05Z",
        "2026-02-30T03:04:05Z",
        "2026-01-02T24:04:05Z",
        "2026-01-02T03:04:05.Z",
        "2026-01-02T03:04:05.1234567890Z",
        "9999999999-01-02T03:04:05Z",
        "àààà-01-02T03:04:05Z",
    ] {
        assert!(parse_record(&event(time, "")).is_none(), "{time}");
    }
}

#[test]
fn reads_named_data_in_order() {
    let record = parse(
        "<EventData><Data Name='Threat Name'>Test:Win32/A&amp;B</Data><Data Name='Empty'/>\
         <Data Name='Path'>file:_C:\\x &#60;y&#x3E; <![CDATA[<z>]]></Data>\
         <Data Name='Blank'></Data><Data Name='Spaces'>  a  </Data></EventData>",
    );
    assert_eq!(
        pairs(&record),
        [
            ("Threat Name", "Test:Win32/A&B"),
            ("Empty", ""),
            ("Path", "file:_C:\\x <y> <z>"),
            ("Blank", ""),
            ("Spaces", "  a  "),
        ]
    );
}

#[test]
fn reads_data_without_names() {
    let record = parse("<EventData><Data>one</Data><Data/><Data>two</Data></EventData>");
    assert_eq!(pairs(&record), [("", "one"), ("", ""), ("", "two")]);
}

#[test]
fn reads_user_data() {
    let record = parse(
        "<UserData><Operation_Invented xmlns='urn:invented'><Namespace>root\\x</Namespace>\
         <Nested><Inner>1</Inner></Nested><Cause/></Operation_Invented></UserData>",
    );
    assert_eq!(
        pairs(&record),
        [("Namespace", "root\\x"), ("Inner", "1"), ("Cause", "")]
    );
}

#[test]
fn refuses_what_is_not_a_whole_record() {
    let good = event(
        "2026-01-02T03:04:05Z",
        "<EventData><Data>a</Data></EventData>",
    );
    assert!(parse_record(&good).is_some());
    let huge = "a".repeat(2 * 1024 * 1024);
    let many = "<Data/>".repeat(5_000);
    let deep = format!("{}{}", "<a>".repeat(5_000), "</a>".repeat(5_000));
    for bad in [
        String::new(),
        "not xml".to_owned(),
        "<Event/>".to_owned(),
        good[..good.len() - 8].to_owned(),
        good.replace("<EventID Qualifiers='0'>1116</EventID>", ""),
        good.replace("1116", "-1"),
        good.replace(">42<", ">x<"),
        good.replace("ProcessID='812'", "ProcessID='99999999999'"),
        good.replace(">a<", ">&nope;<"),
        good.replace(">a<", &format!(">{huge}<")),
        good.replace("<Data>a</Data>", &many),
        good.replace("<Data>a</Data>", &deep),
    ] {
        assert!(parse_record(&bad).is_none(), "{:.200}", bad);
    }
}

#[test]
fn an_impossible_character_reference_is_replaced() {
    let record = parse("<EventData><Data>a&#0;b&#xD800;</Data></EventData>");
    assert_eq!(pairs(&record), [("", "a\u{FFFD}b\u{FFFD}")]);
}

#[test]
fn debug_output_has_no_values() {
    let record = parse("<EventData><Data Name='ScriptBlockText'>SECRET</Data></EventData>");
    let shown = format!("{record:?}");
    assert!(shown.contains("ScriptBlockText") && !shown.contains("SECRET"));
}

#[cfg(windows)]
mod system {
    use std::sync::mpsc;
    use std::time::Duration;

    use tripwarden_core::Timestamp;
    use tripwarden_win::event_log::{LogReadError, LogSubscription};

    #[test]
    fn a_missing_channel_is_told_apart() {
        let result = LogSubscription::start("Tripwarden-No-Such-Channel", &[1], None, |_| {});
        assert!(matches!(result, Err(LogReadError::MissingChannel)));
    }

    #[test]
    fn a_query_needs_an_id() {
        let result = LogSubscription::start("Application", &[], None, |_| {});
        assert!(matches!(result, Err(LogReadError::Os(_))));
    }

    #[test]
    fn replays_from_a_time_and_closes() {
        // The Application log is readable without administrator rights.
        let (sender, receiver) = mpsc::channel();
        let since = Timestamp(0);
        let ids: Vec<u32> = (0..20).collect();
        let subscription = LogSubscription::start("Application", &ids, Some(since), move |r| {
            let _ = sender.send((r.record, r.at));
        })
        .expect("subscription");
        let delivered: Vec<_> =
            std::iter::from_fn(|| receiver.recv_timeout(Duration::from_millis(500)).ok())
                .take(50)
                .collect();
        assert!(delivered.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(delivered.iter().all(|&(_, at)| at >= since));
        assert!(subscription.status().error.is_none());
        drop(subscription);
        // The callback is gone together with its sender.
        while receiver.try_recv().is_ok() {}
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn a_future_start_delivers_nothing_old() {
        let (sender, receiver) = mpsc::channel();
        let far = Timestamp(i64::MAX);
        let subscription =
            LogSubscription::start("Application", &[1000, 1001], Some(far), move |r| {
                let _ = sender.send(r.record);
            })
            .expect("subscription");
        assert!(receiver.recv_timeout(Duration::from_millis(500)).is_err());
        drop(subscription);
    }

    #[test]
    #[ignore = "needs administrator rights"]
    fn the_watched_channels_open_and_close() {
        for (channel, ids) in [
            (
                "Microsoft-Windows-Windows Defender/Operational",
                vec![1116, 1117, 5001, 5007],
            ),
            ("Microsoft-Windows-PowerShell/Operational", vec![4104]),
            ("PowerShellCore/Operational", vec![4104]),
            ("System", vec![7045]),
            ("Microsoft-Windows-WMI-Activity/Operational", vec![5861]),
            ("Security", vec![1102]),
        ] {
            for since in [None, Some(Timestamp(0))] {
                match LogSubscription::start(channel, &ids, since, |_| {}) {
                    Ok(subscription) => {
                        std::thread::sleep(Duration::from_millis(200));
                        assert!(subscription.status().error.is_none(), "{channel}");
                    }
                    // PowerShell 7 may not be installed.
                    Err(LogReadError::MissingChannel) if channel.starts_with("PowerShellCore") => {}
                    Err(error) => panic!("{channel}: {error}"),
                }
            }
        }
    }
}
