//! `scan`, with a tree of folders written by hand.

mod common;

use common::*;
use serde_json::{Value, json};
use tripwarden_cli::{Exit, LinkError, NodeKind};
use tripwarden_core::{KnownMalware, MalwareSource, Weight, WinPath, YaraMatch};
use tripwarden_protocol::{ErrorCode, NotExamined, Request, Response, ScanReport};

use NodeKind::{File, Folder, Link, Other, Reparse};

/// `C:\d` with two files and a folder that holds one.
fn some_tree() -> Fake {
    let fake = Fake::default();
    fake.2.folder(
        r"C:\d",
        &[("a.exe", File), ("sub", Folder), ("b.txt", File)],
    );
    fake.2.folder(r"C:\d\sub", &[("c.dll", File)]);
    fake
}

fn sent(fake: &Fake) -> Vec<String> {
    let asked = fake.asked().into_iter();
    asked
        .filter_map(|request| match request {
            Request::ScanFile { path } => Some(path),
            _ => None,
        })
        .collect()
}

fn known() -> ScanReport {
    ScanReport {
        known: Some(KnownMalware {
            name: Some("Test.Name".into()),
            source: MalwareSource::Defender,
        }),
        yara: vec![YaraMatch {
            rule: "Some_Rule".into(),
            weight: Weight::Medium,
            author: Some("someone".into()),
        }],
        finding: Some(12),
        ..nothing_found()
    }
}

fn says(fake: &Fake, path: &str, response: Response) {
    fake.0
        .borrow_mut()
        .scanned
        .insert(path.to_owned(), response);
}

fn failed(reason: &str) -> Response {
    report(ScanReport {
        sha256: None,
        not_examined: Some(NotExamined::Failed {
            reason: reason.into(),
        }),
        ..nothing_found()
    })
}

/// The last line of `--json`.
fn ended(out: &str) -> Value {
    let lines = lines(out);
    let ended = lines
        .iter()
        .rev()
        .find(|line| line["data"]["event"] == "ended");
    ended.unwrap_or_else(|| panic!("{out}"))["data"].clone()
}

#[test]
fn a_file_is_sent_to_be_read() {
    let fake = Fake::default();
    fake.2.node(r"C:\d\a.exe", File);
    let (out, exit) = ran(r"scan C:\d\a.exe", &fake);
    assert_eq!(sent(&fake), [r"C:\d\a.exe"]);
    assert_eq!(exit, Exit::Done);
    assert_eq!(
        out,
        "1 file examined, 0 with something found, 0 not examined.\n\
         Compared with: the lists of known malware, the YARA rules.\n\
         Nothing found.\n"
    );
}

#[test]
fn a_folder_is_read_without_its_folders_unless_asked() {
    let fake = some_tree();
    let (out, _) = ran(r"scan C:\d", &fake);
    assert_eq!(sent(&fake), [r"C:\d\a.exe", r"C:\d\b.txt"]);
    assert!(
        out.contains("Folders inside not entered, for lack of --recursive: 1\n"),
        "{out}"
    );

    let fake = some_tree();
    ran(r"scan C:\d --recursive", &fake);
    assert_eq!(
        sent(&fake),
        [r"C:\d\a.exe", r"C:\d\b.txt", r"C:\d\sub\c.dll"]
    );
}

#[test]
fn every_path_is_made_absolute_with_backslashes() {
    for (typed, wanted) in [
        ("a.exe", r"C:\w\x\a.exe"),
        (r".\a.exe", r"C:\w\x\a.exe"),
        ("../a.exe", r"C:\w\a.exe"),
        (r"..\..\..\..\a.exe", r"C:\a.exe"),
        (r"\a.exe", r"C:\a.exe"),
        ("c:a.exe", r"C:\w\x\a.exe"),
        ("D:/e//f.exe", r"D:\e\f.exe"),
        (r"\\?\D:\e\f.exe", r"D:\e\f.exe"),
        (r"D:\e\f\..\g.exe", r"D:\e\g.exe"),
    ] {
        let fake = Fake::default();
        *fake.2.current.borrow_mut() = Some(WinPath::new(r"C:\w\x"));
        fake.2.node(wanted, File);
        ran(&format!("scan {typed}"), &fake);
        assert_eq!(sent(&fake), [wanted], "{typed}");
    }
}

#[test]
fn what_the_service_would_refuse_is_not_sent_and_is_told() {
    for (typed, why) in [
        (r"\\server\share\a.exe", "network_path"),
        ("//server/share/a.exe", "network_path"),
        (r"\\?\UNC\server\share\a.exe", "network_path"),
        (r"\\.\PhysicalDrive0", "device_path"),
        (r"\\?\Volume{0}\a.exe", "device_path"),
        ("E:a.exe", "another_drive"),
    ] {
        let fake = Fake::default();
        *fake.2.current.borrow_mut() = Some(WinPath::new(r"C:\w"));
        let (out, exit) = ran(&format!("scan {typed} --json --fail-on found"), &fake);
        assert!(sent(&fake).is_empty(), "{typed}");
        assert_eq!(exit, Exit::CheckIncomplete, "{typed}");
        let first = &lines(&out)[0]["data"];
        assert_eq!(first["event"], "file", "{out}");
        assert_eq!(first["path"]["text"], typed, "{out}");
        assert_eq!(first["not_examined"]["why"], why, "{out}");
        assert_eq!(ended(&out)["not_examined"], 1, "{out}");
    }
}

#[test]
fn a_relative_path_needs_a_current_folder_on_a_disk() {
    for current in [None, Some(r"\\server\share")] {
        let fake = Fake::default();
        *fake.2.current.borrow_mut() = current.map(WinPath::new);
        let (out, exit) = ran("scan a.exe --json", &fake);
        assert!(sent(&fake).is_empty());
        assert_eq!(exit, Exit::Failed);
        assert_eq!(
            lines(&out)[0]["data"]["not_examined"]["why"],
            "no_current_folder"
        );
    }
}

#[test]
fn a_name_that_cannot_be_represented_is_not_sent() {
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[]);
    let lost = |name: &str| WinPath {
        text: name.into(),
        lossy: true,
    };
    fake.2.folders.borrow_mut().insert(
        r"C:\d".into(),
        vec![(lost("a\u{fffd}.exe"), File), (lost("f\u{fffd}"), Folder)],
    );
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    assert!(sent(&fake).is_empty());
    let lines = lines(&out);
    assert_eq!(lines[0]["data"]["path"]["lossy"], true, "{out}");
    assert_eq!(
        lines[0]["data"]["not_examined"]["why"],
        "unrepresentable_name"
    );
    assert_eq!(lines[1]["data"]["event"], "folder");
    assert_eq!(lines[1]["data"]["why"], "unrepresentable_name");
    assert_eq!(ended(&out)["folders_not_listed"], 1);
    assert_eq!(fake.2.listed.borrow().len(), 1);
}

#[test]
fn links_are_counted_and_never_followed() {
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[("j", Link), ("s", Link)]);
    fake.2.folder(r"C:\d\j", &[("x.exe", File)]);
    let (out, exit) = ran(r"scan C:\d --recursive --fail-on found", &fake);
    assert!(sent(&fake).is_empty());
    assert_eq!(fake.2.listed.borrow().len(), 1);
    assert!(out.contains("Links not followed: 2\n"), "{out}");
    assert!(out.ends_with("Nothing was examined.\n"), "{out}");
    assert_eq!(exit, Exit::CheckIncomplete);

    // One that is named is something that was asked for and not done.
    let fake = Fake::default();
    fake.2.node(r"C:\l", Link);
    let (out, exit) = ran(r"scan C:\l --fail-on found", &fake);
    assert!(out.starts_with(r"C:\l: not examined: "), "{out}");
    assert_eq!(exit, Exit::CheckIncomplete);
}

#[test]
fn other_reparse_folders_and_folders_that_cannot_be_listed_are_not_listed() {
    let fake = Fake::default();
    fake.2.folder(
        r"C:\d",
        &[("cloud", Reparse), ("locked", Folder), ("pipe", Other)],
    );
    fake.2.folder(r"C:\d\cloud", &[("x.exe", File)]);
    let (out, exit) = ran(r"scan C:\d --recursive --json --fail-on found", &fake);
    assert!(sent(&fake).is_empty());
    assert_eq!(exit, Exit::CheckIncomplete);
    let end = ended(&out);
    assert_eq!(end["folders_not_listed"], 2, "{out}");
    assert_eq!(end["not_examined"], 1, "{out}");
    let whys: Vec<String> = lines(&out)
        .iter()
        .filter_map(|line| {
            let data = &line["data"];
            data["why"]
                .as_str()
                .or(data["not_examined"]["why"].as_str())
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(whys, ["reparse_point", "not_a_file", "cannot_list"]);
}

#[test]
fn a_path_that_is_named_and_not_there_is_not_a_success() {
    for (line, wanted) in [
        (r"scan C:\no", Exit::Failed),
        (r"scan C:\no --fail-on found", Exit::CheckIncomplete),
        (r"scan C:\locked", Exit::Failed),
    ] {
        let fake = Fake::default();
        fake.2.node(r"C:\locked", Folder);
        let (out, exit) = ran(line, &fake);
        assert_eq!(exit, wanted, "{line}: {out}");
    }
}

#[test]
fn a_folder_that_keeps_failing_is_given_up() {
    let fake = some_tree();
    fake.2.broken.borrow_mut().push(r"C:\d".into());
    let (out, _) = ran(r"scan C:\d --json", &fake);
    assert_eq!(sent(&fake).len(), 2);
    assert_eq!(ended(&out)["folders_not_listed"], 1, "{out}");
}

#[test]
fn a_path_named_twice_is_walked_once() {
    let fake = some_tree();
    ran(r"scan C:\d C:\d\ C:/d/. --recursive", &fake);
    let listed = fake.2.listed.borrow();
    assert_eq!(*listed, [r"C:\d", r"C:\d\sub"]);
}

#[test]
fn a_tree_without_a_bottom_ends() {
    let fake = Fake::default();
    let name = "n".repeat(200);
    let mut folder = r"C:\d".to_owned();
    for _ in 0..200 {
        fake.2.folder(&folder, &[(&name, Folder)]);
        folder = format!(r"{folder}\{name}");
    }
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    // Longer than a path of Windows can be.
    assert!(fake.2.listed.borrow().len() < 170, "{out}");
    assert_eq!(ended(&out)["folders_not_listed"], 1);
}

#[test]
fn only_so_many_folders_wait_and_are_entered() {
    let fake = Fake::default();
    let name = "n".repeat(250);
    let names: Vec<String> = (0..10_000).map(|n| format!("{name}{n}")).collect();
    let entries: Vec<(&str, NodeKind)> = names.iter().map(|name| (name.as_str(), Folder)).collect();
    fake.2.folder(r"C:\d", &entries);
    for name in &names {
        fake.2.node(&format!(r"C:\d\{name}"), Folder);
    }
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    let kept = fake.2.listed.borrow().len();
    assert!(kept > 1_000 && kept < 9_000, "{kept}");
    let not_listed = ended(&out)["folders_not_listed"].as_u64().unwrap();
    // The root is listed too, and each of those kept cannot be listed by this tree.
    assert_eq!(not_listed, 10_000);

    let fake = Fake::default();
    let names: Vec<String> = (0..100_001).map(|n| n.to_string()).collect();
    let entries: Vec<(&str, NodeKind)> = names.iter().map(|name| (name.as_str(), Folder)).collect();
    fake.2.folder(r"C:\d", &entries);
    for name in &names {
        fake.2.node(&format!(r"C:\d\{name}"), Folder);
    }
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    assert_eq!(fake.2.listed.borrow().len(), 100_000);
    assert_eq!(ended(&out)["stopped_by"], "limit");
}

#[test]
fn it_stops_at_the_limit_of_files_and_says_so() {
    let fake = some_tree();
    let (out, exit) = ran(r"scan C:\d --recursive --limit 2 --fail-on found", &fake);
    assert_eq!(sent(&fake).len(), 2);
    assert_eq!(exit, Exit::CheckIncomplete);
    assert!(out.contains("Stopped at the limit of 2 files"), "{out}");

    let fake = some_tree();
    let (out, exit) = ran(r"scan C:\d --recursive --limit 3 --fail-on found", &fake);
    assert_eq!(exit, Exit::Done, "{out}");
    assert!(!out.contains("limit"), "{out}");
}

#[test]
fn something_found_says_what_by_whom_and_where_to_look() {
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", report(known()));
    let (out, exit) = ran(r"scan C:\d", &fake);
    assert_eq!(exit, Exit::Done);
    let wanted = concat!(
        r"C:\d\a.exe: known malware Test.Name (Microsoft Defender); ",
        "matches the YARA rule Some_Rule by someone\n",
        "  finding 12: tripwarden show 12\n",
        "2 files examined, 1 with something found, 0 not examined.\n",
    );
    assert!(out.starts_with(wanted), "{out}");
    assert!(!out.contains("Nothing found"), "{out}");

    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", report(known()));
    assert_eq!(ran(r"scan C:\d --fail-on found", &fake).1, Exit::Found);
}

#[test]
fn what_is_not_examined_is_grouped_and_is_not_all_clear() {
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", failed("Too large."));
    says(&fake, r"C:\d\b.txt", failed("Too large."));
    let (out, exit) = ran(r"scan C:\d", &fake);
    assert_eq!(exit, Exit::Done);
    assert!(out.contains("0 files examined, 0 with something found, 2 not examined.\n"));
    assert!(
        out.contains("Not examined, and why:\n  2  Too large.\n"),
        "{out}"
    );
    assert_eq!(
        ran(r"scan C:\d --fail-on found", &fake).1,
        Exit::CheckIncomplete
    );

    // Known malware that could not be examined in full is both.
    let fake = some_tree();
    let mut part = known();
    part.not_examined = Some(NotExamined::GaveUp);
    says(&fake, r"C:\d\a.exe", report(part));
    let (out, exit) = ran(r"scan C:\d --fail-on found --json", &fake);
    assert_eq!(exit, Exit::Found);
    let end = ended(&out);
    assert_eq!(
        (&end["found"], &end["not_examined"]),
        (&json!(1), &json!(1))
    );
}

#[test]
fn a_crowd_of_failures_takes_little_room() {
    let fake = Fake::default();
    let names: Vec<String> = (0..100).map(|n| format!("f{n:03}")).collect();
    let entries: Vec<(&str, NodeKind)> = names.iter().map(|name| (name.as_str(), File)).collect();
    fake.2.folder(r"C:\d", &entries);
    for name in &names {
        says(&fake, &format!(r"C:\d\{name}"), failed(name));
    }
    let (out, _) = ran(r"scan C:\d", &fake);
    assert!(out.lines().count() < 50, "{out}");
    assert!(
        out.contains("And 80 more not examined: see them with --json.\n"),
        "{out}"
    );
    assert!(out.contains("  80  other reasons\n"), "{out}");
}

#[test]
fn a_file_read_by_another_path_is_told_by_both() {
    let real = "C:\\Program Files\\a\u{202e}.exe";
    let read_there = |report: ScanReport| {
        Response::Scanned(Box::new(ScanReport {
            read_path: Some(real.into()),
            ..report
        }))
    };
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", read_there(known()));
    let failed = ScanReport {
        not_examined: Some(NotExamined::GaveUp),
        ..nothing_found()
    };
    says(&fake, r"C:\d\b.txt", read_there(failed));
    let (out, _) = ran(r"scan C:\d", &fake);
    // Escaped like every other name.
    let shown = r"C:\Program Files\a\u{202e}.exe";
    let line = format!(r"C:\d\a.exe: read as {shown}: known malware Test.Name");
    assert!(out.contains(&line), "{out}");
    let line = format!(r"C:\d\b.txt: read as {shown}: not examined: ");
    assert!(out.contains(&line), "{out}");

    let (out, _) = ran(r"scan C:\d --all --recursive --json", &fake);
    let files: Vec<Value> = lines(&out)
        .into_iter()
        .map(|line| line["data"].clone())
        .filter(|data| data["event"] == "file")
        .collect();
    assert_eq!(files.len(), 3, "{out}");
    for file in files {
        let expected = if file["path"]["text"] == r"C:\d\sub\c.dll" {
            Value::Null
        } else {
            json!(real)
        };
        assert_eq!(file["read_path"], expected);
    }
}

#[test]
fn the_sources_that_were_used_are_told_and_nothing_is_called_clean() {
    let off = |hash_lists, yara_rules| {
        report(ScanReport {
            hash_lists,
            yara_rules,
            ..nothing_found()
        })
    };
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", off(true, false));
    says(&fake, r"C:\d\b.txt", off(true, false));
    let (out, exit) = ran(r"scan C:\d --fail-on found", &fake);
    assert!(
        out.contains("Compared with: the lists of known malware.\n"),
        "{out}"
    );
    assert_eq!(exit, Exit::Done);

    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", off(false, false));
    says(&fake, r"C:\d\b.txt", off(false, false));
    let (out, exit) = ran(r"scan C:\d --fail-on found", &fake);
    assert!(out.contains("Nothing was compared"), "{out}");
    assert!(!out.contains("Nothing found"), "{out}");
    assert_eq!(exit, Exit::CheckIncomplete);

    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", off(false, true));
    let (out, _) = ran(r"scan C:\d", &fake);
    assert!(
        out.contains("Compared with: the YARA rules; the rest only for part of the files.\n"),
        "{out}"
    );
    for word in ["clean", "safe"] {
        assert!(!out.to_lowercase().contains(word), "{out}");
    }
}

#[test]
fn json_is_one_line_for_each_file_that_matters_and_one_at_the_end() {
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", report(known()));
    let (out, _) = ran(r"scan C:\d --json", &fake);
    let hash = "cd".repeat(32);
    assert_eq!(
        out,
        format!(
            concat!(
                r#"{{"format":1,"command":"scan","data":{{"event":"file","#,
                r#""path":{{"text":"C:\\d\\a.exe","lossy":false}},"read_path":null,"#,
                r#""sha256":"{hash}","#,
                r#""signature":null,"known":{{"name":"Test.Name","source":"defender"}},"#,
                r#""yara":[{{"rule":"Some_Rule","weight":"medium","author":"someone"}}],"#,
                r#""not_examined":null,"finding":12}}}}"#,
                "\n",
                r#"{{"format":1,"command":"scan","data":{{"event":"ended","examined":2,"#,
                r#""found":1,"not_examined":0,"reasons":[],"folders_not_listed":0,"#,
                r#""folders_not_entered":1,"links_not_followed":0,"limit":10000,"#,
                r#""stopped_by":null,"#,
                r#""sources":{{"hash_lists":true,"yara_rules":true}}}}}}"#,
                "\n"
            ),
            hash = hash
        )
    );
    let fake = some_tree();
    let (out, _) = ran(r"scan C:\d --json --all", &fake);
    assert_eq!(lines(&out).len(), 3, "{out}");
    let (text, _) = ran(r"scan C:\d --all", &some_tree());
    assert!(text.starts_with("C:\\d\\a.exe: nothing found\n"), "{text}");
}

#[test]
fn hostile_names_cannot_fake_lines() {
    let fake = Fake::default();
    fake.2
        .folder(r"C:\d", &[("a\nNothing found.\u{202e}", File)]);
    let mut found = known();
    found.yara[0].rule = "r\r\nx\u{2028}".into();
    found.yara[0].author = Some("\u{1b}[2J".into());
    says(&fake, "C:\\d\\a\nNothing found.\u{202e}", report(found));
    let (out, _) = ran(r"scan C:\d", &fake);
    assert!(
        !out.contains(['\r', '\u{1b}', '\u{202e}', '\u{2028}']),
        "{out:?}"
    );
    assert!(out.lines().all(|line| line != "Nothing found."), "{out:?}");
    let (json, _) = ran(r"scan C:\d --json", &fake);
    assert!(json.is_ascii(), "{json}");
}

#[test]
fn a_busy_service_is_asked_again_and_not_for_ever() {
    let busy = || Response::Error(ErrorCode::Busy);
    let fake = Fake::answering([busy(), busy()]);
    fake.2.node(r"C:\a", File);
    let (_, exit) = ran(r"scan C:\a", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(sent(&fake).len(), 3);
    let waited = fake.1.passed.get();
    assert!(
        waited.as_millis() >= 300 && waited.as_secs() < 2,
        "{waited:?}"
    );

    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", busy());
    let (out, exit) = ran(r"scan C:\d --json", &fake);
    assert_eq!(exit, Exit::Refused);
    let tries = sent(&fake).len();
    assert!(tries > 10 && tries < 100, "{tries}");
    assert!(fake.1.passed.get().as_secs() <= 65);
    assert_eq!(ended(&out)["stopped_by"], "error", "{out}");
    assert_eq!(
        lines(&out).last().unwrap()["error"]["code"],
        "busy",
        "{out}"
    );
}

#[test]
fn a_path_that_the_service_does_not_read_is_not_examined() {
    let fake = some_tree();
    says(
        &fake,
        r"C:\d\a.exe",
        Response::Error(ErrorCode::InvalidRequest),
    );
    let (out, exit) = ran(r"scan C:\d --json", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(
        lines(&out)[0]["data"]["not_examined"]["why"],
        "refused_path"
    );
    assert_eq!(sent(&fake).len(), 2);
}

#[test]
fn any_other_refusal_or_a_lost_connection_ends_with_the_counts_so_far() {
    for (answer, code, exit) in [
        (
            Ok(Response::Error(ErrorCode::NotAuthorized)),
            "needs_administrator",
            Exit::NeedsAdministrator,
        ),
        (Ok(Response::Done), "unexpected_answer", Exit::Failed),
        (
            Err(LinkError::Lost("gone".into())),
            "connection_lost",
            Exit::Unreachable,
        ),
    ] {
        let fake = some_tree();
        fake.0.borrow_mut().answers = [Ok(report(nothing_found())), answer].into();
        let (out, got) = ran(r"scan C:\d --recursive --json", &fake);
        assert_eq!(got, exit, "{out}");
        assert_eq!(ended(&out)["examined"], 1, "{out}");
        assert_eq!(lines(&out).last().unwrap()["error"]["code"], code, "{out}");
        assert_eq!(sent(&fake).len(), 2);
    }
    let fake = some_tree();
    fake.0.borrow_mut().answers = [Err(LinkError::NotRunning)].into();
    let (out, exit) = ran(r"scan C:\d", &fake);
    assert_eq!(exit, Exit::Unreachable);
    assert!(
        out.ends_with("error: the service is not running\n"),
        "{out}"
    );
}

#[test]
fn ctrl_c_ends_after_the_answer_under_way() {
    for (line, wanted) in [
        (r"scan C:\d --recursive", Exit::Failed),
        (r"scan C:\d --recursive --fail-on found", Exit::Failed),
    ] {
        let fake = some_tree();
        let asked = fake.clone();
        let (out, exit) = ran_as(line, &fake, true, &|| !sent(&asked).is_empty());
        assert_eq!(sent(&fake).len(), 1);
        assert_eq!(exit, wanted, "{out}");
        assert!(out.contains("1 file examined"), "{out}");
        assert!(
            out.contains("Interrupted: the rest was not looked at.\n"),
            "{out}"
        );
    }
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", report(known()));
    let asked = fake.clone();
    let (_, exit) = ran_as(r"scan C:\d --fail-on found", &fake, true, &|| {
        !sent(&asked).is_empty()
    });
    assert_eq!(exit, Exit::Found);

    // While it waits for a busy service.
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", Response::Error(ErrorCode::Busy));
    let asked = fake.clone();
    let (_, exit) = ran_as(r"scan C:\d", &fake, true, &|| !sent(&asked).is_empty());
    assert_eq!((exit, sent(&fake).len()), (Exit::Failed, 1));
}

#[test]
fn without_an_administrator_nothing_is_walked() {
    let fake = some_tree();
    let (out, exit) = ran_as(r"scan C:\d --json", &fake, false, &|| false);
    assert_eq!(exit, Exit::NeedsAdministrator);
    assert!(out.contains("needs_administrator"), "{out}");
    assert!(fake.asked().is_empty() && fake.2.listed.borrow().is_empty());
}

#[test]
fn what_makes_no_sense_is_a_wrong_use() {
    for line in [
        "scan",
        "scan a --limit 0",
        "scan a --fail-on high",
        "findings --fail-on found",
        "findings --recursive",
    ] {
        assert_eq!(ran(line, &Fake::default()).1, Exit::WrongUse, "{line}");
    }
}

#[test]
fn spaces_and_invisible_characters_cannot_fake_the_text() {
    let name = format!("a.exe{}: nothing found\u{3164}\u{a0}.txt", " ".repeat(300));
    let path = format!(r"C:\d\{name}");
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[(&name, File)]);
    let mut found = known();
    found.yara[0].rule = format!("r{}x", "\u{2800}".repeat(3));
    says(&fake, &path, report(found));
    let (out, _) = ran(r"scan C:\d", &fake);
    assert!(out.contains("a.exe[300 spaces]: nothing found"), "{out}");
    assert!(out.contains(r"\u{3164}\u{a0}.txt"), "{out}");
    assert!(out.contains(r"r\u{2800}\u{2800}\u{2800}x"), "{out}");

    // An enormous one is cut in the middle, and said to be.
    let fake = Fake::default();
    fake.2.node(&format!(r"C:\{}", "n".repeat(30_000)), File);
    says(
        &fake,
        &format!(r"C:\{}", "n".repeat(30_000)),
        failed(&"why ".repeat(10_000)),
    );
    let (out, _) = ran(&format!(r"scan C:\{}", "n".repeat(30_000)), &fake);
    assert!(out.contains("characters left out"), "{out}");
    assert!(out.len() < 5_000, "{}", out.len());
}

/// A folder holding `a`, which holds `b`, which holds a file.
fn deep_tree() -> Fake {
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[("a", Folder)]);
    fake.2.folder(r"C:\d\a", &[("b", Folder)]);
    fake.2.folder(r"C:\d\a\b", &[("x.exe", File)]);
    fake
}

#[test]
fn a_folder_that_became_a_link_while_it_waited_is_not_entered() {
    // Itself, or one that leads to it, before it is listed or while it is opened.
    for (when, turned) in [
        (r"C:\d", r"C:\d\a"),
        (r"C:\d\a", r"C:\d\a"),
        (r"C:\d\a\b", r"C:\d\a\b"),
        (r"C:\d\a\b", r"C:\d\a"),
        (r"C:\d\a\b", r"C:\d"),
    ] {
        for kind in [Link, Reparse] {
            let fake = deep_tree();
            fake.2.swap(when, turned, kind);
            let (out, exit) = ran(r"scan C:\d --recursive --json --fail-on found", &fake);
            assert!(sent(&fake).is_empty(), "{when} {turned}: {out}");
            assert_eq!(
                ended(&out)["folders_not_listed"],
                1,
                "{when} {turned}: {out}"
            );
            assert_eq!(lines(&out)[0]["data"]["why"], "changed", "{out}");
            assert_eq!(exit, Exit::CheckIncomplete);
        }
    }
}

#[test]
fn a_folder_that_changes_while_its_files_are_read_is_left() {
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[("a", Folder)]);
    fake.2.folder(
        r"C:\d\a",
        &[("1.exe", File), ("2.exe", File), ("3.exe", File)],
    );
    fake.2.swap(r"C:\d\a\2.exe", r"C:\d", Link);
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    assert_eq!(sent(&fake), [r"C:\d\a\1.exe"], "{out}");
    assert_eq!(ended(&out)["folders_not_listed"], 1, "{out}");
}

#[test]
fn what_the_host_knows_to_be_on_the_network_is_not_walked() {
    let fake = some_tree();
    fake.2.remote.borrow_mut().push(r"C:\d".into());
    let (out, _) = ran(r"scan C:\d C:\d\a.exe --json --recursive", &fake);
    assert!(sent(&fake).is_empty(), "{out}");
    assert!(fake.2.listed.borrow().is_empty(), "{out}");
    assert_eq!(out.matches("network_path").count(), 2, "{out}");

    // A folder inside, as one mounted from another computer.
    let fake = some_tree();
    fake.2.remote.borrow_mut().push(r"C:\d\sub".into());
    let (out, _) = ran(r"scan C:\d --json --recursive", &fake);
    assert_eq!(sent(&fake), [r"C:\d\a.exe", r"C:\d\b.txt"], "{out}");
    assert_eq!(*fake.2.listed.borrow(), [r"C:\d"]);
    assert!(out.contains("network_path"), "{out}");
}

#[test]
fn a_folder_too_far_down_is_not_entered() {
    let fake = Fake::default();
    let mut folder = r"C:\d".to_owned();
    for _ in 0..300 {
        fake.2.folder(&folder, &[("n", Folder)]);
        folder.push_str(r"\n");
    }
    let (out, _) = ran(r"scan C:\d --recursive --json", &fake);
    assert_eq!(fake.2.listed.borrow().len(), 257, "{out}");
    assert!(out.contains("too_deep"), "{out}");
}

#[test]
fn a_limit_reached_is_never_a_success() {
    for line in [
        r"scan C:\d --recursive --limit 2",
        r"scan C:\d --recursive --limit 2 --json",
    ] {
        assert_eq!(ran(line, &some_tree()).1, Exit::CheckIncomplete, "{line}");
    }
    // Of folders: too many waiting, too many entered, too far down.
    for (count, name) in [(10_000, "n".repeat(250)), (100_001, String::new())] {
        let fake = Fake::default();
        let names: Vec<String> = (0..count).map(|n| format!("{name}{n}")).collect();
        let entries: Vec<(&str, NodeKind)> =
            names.iter().map(|name| (name.as_str(), Folder)).collect();
        fake.2.folder(r"C:\d", &entries);
        for name in &names {
            fake.2.folder(&format!(r"C:\d\{name}"), &[]);
        }
        let (_, exit) = ran(r"scan C:\d --recursive --json", &fake);
        assert_eq!(exit, Exit::CheckIncomplete, "{count}");
    }
    let fake = Fake::default();
    let mut folder = r"C:\d".to_owned();
    for _ in 0..300 {
        fake.2.folder(&folder, &[("n", Folder)]);
        folder.push_str(r"\n");
    }
    let (_, exit) = ran(r"scan C:\d --recursive", &fake);
    assert_eq!(exit, Exit::CheckIncomplete);
}

#[test]
fn a_file_named_and_not_examined_is_not_a_success() {
    let long = format!(r"C:\{}", "n".repeat(40_000));
    for (path, answer) in [
        (r"C:\a.exe", Some(failed("in use"))),
        (
            r"C:\a.exe",
            Some(Response::Error(ErrorCode::InvalidRequest)),
        ),
        (long.as_str(), None),
    ] {
        let fake = Fake::default();
        fake.2.node(path, File);
        if let Some(answer) = answer {
            says(&fake, path, answer);
        }
        let (out, exit) = ran(&format!("scan {path}"), &fake);
        assert_eq!(exit, Exit::Failed, "{out}");
    }
    // Inside a folder it does not change the code.
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", failed("in use"));
    assert_eq!(ran(r"scan C:\d", &fake).1, Exit::Done);
}

#[test]
fn a_verdict_about_no_file_is_not_all_clear() {
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[]);
    let (_, exit) = ran(r"scan C:\d --fail-on found", &fake);
    assert_eq!(exit, Exit::CheckIncomplete);
    assert_eq!(ran(r"scan C:\d", &fake).1, Exit::Done);
}

#[test]
fn what_was_found_weighs_more_than_an_error_that_comes_after() {
    for (line, wanted) in [
        (r"scan C:\d --fail-on found", Exit::Found),
        (r"scan C:\d --fail-on found --json", Exit::Found),
        (r"scan C:\d --json", Exit::Unreachable),
    ] {
        let fake = some_tree();
        fake.0.borrow_mut().answers =
            [Ok(report(known())), Err(LinkError::Lost("gone".into()))].into();
        let (out, exit) = ran(line, &fake);
        assert_eq!(exit, wanted, "{line}: {out}");
        assert!(out.contains("connection to the service was lost"), "{out}");
    }
}

#[test]
fn an_internal_error_on_one_file_does_not_stop_the_scan() {
    for (code, why) in [
        (ErrorCode::Internal, "internal_error"),
        (ErrorCode::TooLarge, "too_large_answer"),
    ] {
        for (line, wanted) in [
            (r"scan C:\d --json", Exit::Failed),
            (r"scan C:\d --json --fail-on found", Exit::CheckIncomplete),
        ] {
            let fake = some_tree();
            says(&fake, r"C:\d\a.exe", Response::Error(code));
            let (out, exit) = ran(line, &fake);
            assert_eq!(sent(&fake).len(), 2, "{out}");
            assert_eq!(lines(&out)[0]["data"]["not_examined"]["why"], why, "{out}");
            assert_eq!(ended(&out)["examined"], 1, "{out}");
            assert_eq!(exit, wanted, "{line}");
        }
    }
}

#[test]
fn what_was_found_is_told_by_the_code_even_when_it_cannot_be_written() {
    use tripwarden_cli::{Around, Parsed, parse, run};
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", report(known()));
    let Ok(Parsed::Run(invocation)) = parse(&args(r"scan C:\d --fail-on found")) else {
        panic!("a command");
    };
    let around = Around {
        elevated: true,
        clock: &*fake.1,
        interrupted: &|| false,
        tree: &*fake.2,
    };
    let exit = run(&invocation, || fake.connect(), &around, &mut Full);
    assert_eq!(exit, Some(Ok(Exit::Found)));
}

#[test]
fn which_sources_were_used_is_said_by_the_files_that_were_examined() {
    // One that was not examined used none.
    let unexamined = || {
        report(ScanReport {
            sha256: None,
            not_examined: Some(NotExamined::Failed {
                reason: "in use".into(),
            }),
            hash_lists: false,
            yara_rules: false,
            ..nothing_found()
        })
    };
    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", unexamined());
    let (out, _) = ran(r"scan C:\d", &fake);
    assert!(
        out.contains("Compared with: the lists of known malware, the YARA rules.\n"),
        "{out}"
    );

    let fake = some_tree();
    says(&fake, r"C:\d\a.exe", unexamined());
    says(&fake, r"C:\d\b.txt", unexamined());
    let (out, exit) = ran(r"scan C:\d --fail-on found", &fake);
    assert!(out.contains("No file was examined in full."), "{out}");
    assert!(!out.contains("Nothing was compared"), "{out}");
    assert_eq!(exit, Exit::CheckIncomplete);
}

#[test]
fn a_folder_swapped_while_it_is_opened_is_not_taken_for_the_one_found() {
    // What the link leads to is empty: no file would give it away.
    let fake = Fake::default();
    fake.2.folder(r"C:\d", &[]);
    fake.2.swap(r"C:\d", r"C:\d", Link);
    let (out, _) = ran(r"scan C:\d --json", &fake);
    assert_eq!(ended(&out)["folders_not_listed"], 1, "{out}");
    assert_eq!(lines(&out)[0]["data"]["why"], "changed", "{out}");
}
