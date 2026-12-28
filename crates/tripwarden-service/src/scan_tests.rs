//! One file read because somebody asked.

use tripwarden_core::{
    Action, AnalysisOutcome, EventKind, FileAnalysis, FileFacts, KnownMalware, Level,
    MalwareSource, Sha256, Signature, Weight, WinPath, YaraMatch,
};
use tripwarden_protocol::{Caller, ErrorCode, NotExamined, Part, Request, Response, ScanReport};

use crate::room_tests::{accept, finding};
use crate::tests::{answer, asked, at, news, notified, open, see, unsigned};
use crate::{Core, Output, Reading, Reply};

fn scan(core: &mut Core, seconds: i64, path: &str) -> (Reply, Vec<Output>) {
    let request = Request::ScanFile { path: path.into() };
    core.handle(&request, Caller::Administrator, at(seconds))
}

/// Asks for a file that must be taken: the number its answer will carry.
fn later(core: &mut Core, seconds: i64, path: &str) -> (u64, Vec<Output>) {
    match scan(core, seconds, path) {
        (Reply::Later(request), outputs) => (request, outputs),
        (Reply::Now(response), _) => panic!("{path}: {response:?}"),
    }
}

fn now(core: &mut Core, seconds: i64, path: &str) -> Response {
    match scan(core, seconds, path) {
        (Reply::Now(response), outputs) => {
            assert!(asked(&outputs).is_empty(), "{path}");
            response
        }
        (Reply::Later(_), _) => panic!("{path} is read"),
    }
}

fn reports(outputs: &[Output]) -> Vec<(u64, &ScanReport)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Answer {
                request,
                response: Response::Scanned(report),
            } => Some((*request, &**report)),
            _ => None,
        })
        .collect()
}

fn read(path: &str) -> FileAnalysis {
    FileAnalysis {
        path: WinPath::new(path),
        sha256: Some(Sha256([9; 32])),
        outcome: AnalysisOutcome::Completed { yara: Vec::new() },
        known: None,
    }
}

fn malware(path: &str) -> FileAnalysis {
    FileAnalysis {
        known: Some(KnownMalware {
            name: Some("Demo".into()),
            source: MalwareSource::Defender,
        }),
        ..read(path)
    }
}

/// A finding whose files the service wants read, each with a content of its own.
fn wanting(core: &mut Core, id: u64, names: &[&str]) -> Vec<Output> {
    let mut one = finding(id, Level::Review);
    one.clues[0].weight = Weight::Medium;
    let file = one.files.remove(0);
    for (at, name) in names.iter().enumerate() {
        let mut file = file.clone();
        file.path = WinPath::new(*name);
        file.sha256 = Some(Sha256([100 + u8::try_from(at).unwrap(); 32]));
        one.files.push(file);
    }
    accept(core, one, 1)
}

#[test]
fn a_requested_file_is_read_and_the_answer_comes_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let (request, outputs) = later(&mut core, 1, r"C:\Demo\a.exe");
    assert_eq!(asked(&outputs), [r"C:\Demo\a.exe"]);
    assert!(reports(&outputs).is_empty());

    let outputs = core.result(read(r"C:\Demo\a.exe"), at(2));
    let expected = ScanReport {
        read_path: None,
        sha256: Some(Sha256([9; 32])),
        signature: None,
        known: None,
        yara: Vec::new(),
        not_examined: None,
        hash_lists: false,
        yara_rules: true,
        finding: None,
    };
    assert_eq!(reports(&outputs), [(request, &expected)]);
    assert!(news(&outputs).is_empty());
}

#[test]
fn a_path_that_is_not_a_plain_file_on_a_disk_is_refused_unopened() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let long = format!(r"C:\{}", "a".repeat(32_765));
    let refused = [
        "",
        "a.exe",
        r"\a.exe",
        r"1:\a.exe",
        r"ab\a.exe",
        "C:a.exe",
        r"C:\",
        r"C:\Demo\",
        "C:/Demo/a.exe",
        r"C:\Demo/a.exe",
        r"\\server\share\a.exe",
        "//server/share/a.exe",
        r"\\?\UNC\server\share\a.exe",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\Demo\a.exe",
        r"\??\C:\Demo\a.exe",
        r"C:\Demo\a.exe:stream",
        r"C:\Demo\a.exe::$DATA",
        r"C:\Demo\..\a.exe",
        r"C:\Demo\.\a.exe",
        r"C:\Demo\.. \a.exe",
        r"C:\Demo\\a.exe",
        r"C:\Demo\*.exe",
        r"C:\Demo\a?.exe",
        r#"C:\Demo\a".exe"#,
        r"C:\Demo\a<b.exe",
        "C:\\Demo\\a\n.exe",
        "C:\\Demo\\a\0.exe",
        "C:\\Demo\\a\u{fffd}.exe",
        r"C:\Demo\NUL",
        r"C:\Demo\con ",
        r"C:\Demo\Com1\a.exe",
        // Windows drops these at the end of a name, and opens another file.
        r"C:\Demo\a.exe.",
        r"C:\Demo\a.exe ",
        r"C:\Demo.\a.exe",
        r"C:\Demo \a.exe",
        r"C:\Demo\...\a.exe",
        // A device whatever follows its name.
        r"C:\Demo\NUL.txt",
        r"C:\Demo\nul .tar.gz",
        r"C:\Demo\aux.c\a.exe",
        r"C:\Demo\COM0",
        "C:\\Demo\\COM\u{b9}",
        "C:\\Demo\\com\u{b2}.log",
        "C:\\Demo\\LPT\u{b3}",
        r"C:\Demo\CONIN$",
        r"C:\Demo\conout$.txt",
        &long,
    ];
    for path in refused {
        let response = now(&mut core, 1, path);
        assert_eq!(
            response,
            Response::Error(ErrorCode::InvalidRequest),
            "{path:?}"
        );
    }
    let longest = &long[..32_767];
    for path in [
        longest,
        r"d:\Demo dir\a.b.exe",
        r"C:\Demo\null.txt",
        r"C:\Demo\console",
        r"C:\Demo\a.nul",
        r"C:\Demo\.con",
        r"C:\Demo\ a.exe",
        r"C:\Demo\COM10",
        r"C:\Windows\System32\notepad.exe",
    ] {
        later(&mut core, 1, path);
        core.result(read(path), at(1));
    }
}

#[test]
fn a_requested_file_goes_before_those_waiting_and_stops_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1", r"C:\F\2", r"C:\F\3"]);
    let outputs = core.tick(at(1));
    assert_eq!(asked(&outputs), [r"C:\F\1"]);

    let (_, outputs) = later(&mut core, 2, r"C:\S\a");
    assert!(asked(&outputs).is_empty(), "one file at a time");
    let outputs = core.result(read(r"C:\F\1"), at(3));
    assert_eq!(asked(&outputs), [r"C:\S\a"]);
}

#[test]
fn requested_files_and_those_of_findings_take_turns() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1", r"C:\F\2", r"C:\F\3"]);
    let outputs = core.tick(at(1));
    let mut current = asked(&outputs)[0].to_owned();
    let mut order = vec![current.clone()];
    let mut next = 0;
    let mut ask = |core: &mut Core| {
        next += 1;
        let (_, outputs) = later(core, 2, &format!(r"C:\S\{next}"));
        assert!(asked(&outputs).is_empty());
    };
    for _ in 0..4 {
        ask(&mut core);
    }
    for _ in 0..6 {
        // Somebody asks again as soon as there is room: the flood never ends.
        ask(&mut core);
        let outputs = core.result(read(&current), at(3));
        current = asked(&outputs)[0].to_owned();
        order.push(current.clone());
    }
    assert_eq!(
        order,
        [
            r"C:\F\1", r"C:\S\1", r"C:\F\2", r"C:\S\2", r"C:\F\3", r"C:\S\3", r"C:\S\4"
        ]
    );
}

#[test]
fn only_a_few_requested_files_wait_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for number in 0..8 {
        later(&mut core, 1, &format!(r"C:\S\{number}"));
    }
    let busy = Response::Error(ErrorCode::Busy);
    assert_eq!(now(&mut core, 1, r"C:\S\8"), busy);
    // Also for a file that is waiting already: each caller takes a place.
    assert_eq!(now(&mut core, 1, r"C:\S\3"), busy);
    core.result(read(r"C:\S\0"), at(2));
    later(&mut core, 2, r"C:\S\8");
    assert_eq!(now(&mut core, 2, r"C:\S\9"), busy);
}

#[test]
fn requests_of_who_is_gone_leave_their_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    // One is being read, slowly, and the others wait.
    let gone: Vec<u64> = (0..8)
        .map(|number| later(&mut core, 1, &format!(r"C:\S\{number}")).0)
        .collect();
    for &request in &gone {
        core.cancel_scan(request);
        // Said twice, or too late, it does no harm.
        core.cancel_scan(request);
    }
    let (request, outputs) = later(&mut core, 2, r"C:\S\new");
    assert!(asked(&outputs).is_empty(), "one file is read at a time");
    let outputs = core.result(read(r"C:\S\0"), at(3));
    assert!(reports(&outputs).is_empty());
    // What nobody wants any more is not read.
    assert_eq!(asked(&outputs), [r"C:\S\new"]);
    let outputs = core.result(read(r"C:\S\new"), at(4));
    assert_eq!(reports(&outputs)[0].0, request);
}

#[test]
fn who_is_gone_takes_no_answer_from_others_who_want_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\S\a";
    let (other, _) = later(&mut core, 1, r"C:\S\b");
    let (gone, _) = later(&mut core, 1, path);
    let (stays, _) = later(&mut core, 1, path);
    core.cancel_scan(gone);
    let outputs = core.result(read(r"C:\S\b"), at(2));
    assert_eq!(reports(&outputs)[0].0, other);
    // Also when one more goes while the file is read.
    let (late, _) = later(&mut core, 2, path);
    core.cancel_scan(late);
    let outputs = core.result(read(path), at(3));
    let answered: Vec<u64> = reports(&outputs).iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [stays]);
    assert!(asked(&outputs).is_empty());
}

#[test]
fn what_is_found_for_who_is_gone_is_reported_all_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\S\a.exe";
    let (gone, _) = later(&mut core, 1, path);
    core.cancel_scan(gone);
    let outputs = core.result(malware(path), at(2));
    assert!(reports(&outputs).is_empty());
    assert_eq!(notified(&outputs).len(), 1);
    // And known to who asks next.
    let (request, _) = later(&mut core, 3, path);
    let outputs = core.result(malware(path), at(4));
    let (answered, report) = reports(&outputs)[0];
    assert_eq!(answered, request);
    assert!(report.finding.is_some());
}

#[test]
fn a_reading_answers_only_those_who_asked_before_it_began() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let (first, _) = later(&mut core, 1, r"C:\S\a");
    // The reading of the first has begun: the file may have changed since.
    let (second, _) = later(&mut core, 1, r"C:\S\a");
    let (third, _) = later(&mut core, 1, r"C:\S\a");

    let outputs = core.result(read(r"C:\S\a"), at(2));
    assert_eq!(reports(&outputs).len(), 1);
    assert_eq!(reports(&outputs)[0].0, first);
    assert_eq!(asked(&outputs), [r"C:\S\a"]);
    let outputs = core.result(read(r"C:\S\a"), at(3));
    let answered: Vec<u64> = reports(&outputs).iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [second, third]);
    assert!(asked(&outputs).is_empty());
}

#[test]
fn a_file_of_a_finding_being_read_does_not_answer_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1"]);
    core.tick(at(1));
    let (request, _) = later(&mut core, 2, r"C:\F\1");
    let outputs = core.result(read(r"C:\F\1"), at(3));
    assert!(reports(&outputs).is_empty());
    assert_eq!(asked(&outputs), [r"C:\F\1"]);
    let outputs = core.result(read(r"C:\F\1"), at(4));
    assert_eq!(reports(&outputs)[0].0, request);
}

#[test]
fn known_malware_becomes_a_finding_and_the_answer_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\Demo\bad.exe";
    let (_, _) = later(&mut core, 1, path);
    let outputs = core.result(malware(path), at(2));
    let told = notified(&outputs);
    assert_eq!(told.len(), 1);
    let (id, level) = told[0];
    assert_eq!(level, Level::High);
    let report = reports(&outputs)[0].1;
    assert_eq!(report.finding, Some(id));
    assert_eq!(report.known, malware(path).known);
    assert!(
        matches!(outputs.first(), Some(Output::Answer { .. })),
        "who asked comes before who only listens"
    );
    // The rules have nothing new to say the second time: the answer still names it.
    later(&mut core, 3, path);
    let outputs = core.result(malware(path), at(4));
    assert!(notified(&outputs).is_empty());
    assert_eq!(reports(&outputs)[0].1.finding, Some(id));
}

#[test]
fn with_the_facts_of_the_file_the_finding_proposes_the_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\Demo\bad.exe";
    let (_, _) = later(&mut core, 1, path);
    let facts = FileFacts {
        real_path: None,
        path: WinPath::new(path),
        sha256: read(path).sha256,
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    // Read by the caller of the core and given to it before the result.
    let outputs = see(&mut core, at(2), EventKind::FileFacts { facts });
    assert!(asked(&outputs).is_empty() && news(&outputs).is_empty());
    let outputs = core.result(malware(path), at(2));
    let report = reports(&outputs)[0].1;
    assert_eq!(report.signature, Some(Signature::Unsigned));
    let id = report.finding.unwrap();
    let request = Request::Finding { id };
    match answer(&mut core, at(2), &request, Caller::User).0 {
        Response::Finding(view) => assert_eq!(
            view.finding.actions,
            [Action::Quarantine {
                path: WinPath::new(path),
                sha256: Sha256([9; 32]),
            }]
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_rule_match_is_told_with_its_weight_and_author() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\Demo\odd.ps1";
    let found = YaraMatch {
        rule: "demo_rule".into(),
        weight: Weight::Medium,
        author: Some("someone".into()),
    };
    later(&mut core, 1, path);
    let analysis = FileAnalysis {
        outcome: AnalysisOutcome::Completed {
            yara: vec![found.clone()],
        },
        ..read(path)
    };
    let outputs = core.result(analysis, at(2));
    let report = reports(&outputs)[0].1;
    assert_eq!(report.yara, [found]);
    let summaries = news(&outputs);
    assert_eq!(report.finding, Some(summaries[0].id));
    assert_eq!(summaries[0].level, Level::Review);
}

#[test]
fn a_match_in_a_program_that_was_started_names_its_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for kind in unsigned(1, "seen.exe", 9) {
        see(&mut core, at(1), kind);
    }
    let path = r"C:\Users\user\AppData\Local\Temp\seen.exe";
    // The finding about the program has it read; that reading is none of the request's.
    core.result(read(path), at(2));
    later(&mut core, 3, path);
    let outputs = core.result(malware(path), at(4));
    let report = reports(&outputs)[0].1;
    assert!(report.finding.is_some());
    assert_eq!(report.signature, Some(Signature::Unsigned));
}

#[test]
fn a_file_in_which_nothing_was_found_is_not_remembered() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let content = read(r"C:\F\1").sha256;
    for number in 0..200 {
        let path = format!(r"C:\S\{number}");
        later(&mut core, 1, &path);
        core.result(read(&path), at(1));
    }
    assert_eq!(core.analyses.remembered(), 0);
    // So a finding about the same content has it read.
    let mut one = finding(1, Level::Review);
    one.clues[0].weight = Weight::Medium;
    one.files[0].sha256 = content;
    accept(&mut core, one, 2);
    assert_eq!(asked(&core.tick(at(2))).len(), 1);
}

#[test]
fn a_file_that_could_not_be_read_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    later(&mut core, 1, r"C:\S\gone");
    let analysis = FileAnalysis {
        sha256: None,
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: "é".repeat(5_000),
        },
        ..read(r"C:\S\gone")
    };
    let outputs = core.result(analysis, at(2));
    let report = reports(&outputs)[0].1;
    let reason = "é".repeat(500);
    assert_eq!(report.not_examined, Some(NotExamined::Failed { reason }));
    assert_eq!(report.sha256, None);
    assert_eq!(report.finding, None);
}

#[test]
fn a_stopped_analyzer_answers_everyone_and_takes_no_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    later(&mut core, 1, r"C:\S\a");
    later(&mut core, 1, r"C:\S\b");
    let outputs = core.part_failed(Part::Analyzer, true);
    let why: Vec<_> = reports(&outputs)
        .iter()
        .map(|(_, report)| report.not_examined.clone())
        .collect();
    assert_eq!(why, vec![Some(NotExamined::AnalyzerStopped); 2]);
    match now(&mut core, 2, r"C:\S\c") {
        Response::Scanned(report) => {
            assert_eq!(report.not_examined, Some(NotExamined::AnalyzerStopped));
        }
        other => panic!("{other:?}"),
    }
    core.part_failed(Part::Analyzer, false);
    // The reading that was under way has not come back: the next one waits for it.
    let (request, outputs) = later(&mut core, 3, r"C:\S\c");
    assert!(asked(&outputs).is_empty());
    let outputs = core.result(read(r"C:\S\a"), at(4));
    assert!(reports(&outputs).is_empty());
    assert_eq!(asked(&outputs), [r"C:\S\c"]);
    let outputs = core.result(read(r"C:\S\c"), at(5));
    assert_eq!(reports(&outputs)[0].0, request);
}

#[test]
fn a_service_that_stops_answers_everyone() {
    for by_request in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        later(&mut core, 1, r"C:\S\a");
        later(&mut core, 1, r"C:\S\b");
        let outputs = if by_request {
            core.handle(&Request::StopProtection, Caller::Administrator, at(2))
                .1
        } else {
            core.stop(at(2))
        };
        let why: Vec<_> = reports(&outputs)
            .iter()
            .map(|(_, report)| report.not_examined.clone())
            .collect();
        assert_eq!(why, vec![Some(NotExamined::ServiceStopping); 2]);
        assert_eq!(
            now(&mut core, 3, r"C:\S\c"),
            Response::Error(ErrorCode::Busy)
        );
    }
}

#[test]
fn a_request_without_a_result_is_given_up_and_frees_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1"]);
    let outputs = core.tick(at(1));
    assert_eq!(asked(&outputs), [r"C:\F\1"]);
    core.result(read(r"C:\F\1"), at(1));
    for number in 0..8 {
        later(&mut core, 2, &format!(r"C:\S\{number}"));
    }
    assert!(given_up(&mut core, 301).is_empty());
    // Only the one being read: the others have not begun, and the next of them does now.
    let outputs = core.tick(at(302));
    assert_eq!(reports(&outputs).len(), 1);
    assert_eq!(asked(&outputs), [r"C:\S\1"]);
    let (request, _) = later(&mut core, 303, r"C:\S\next");
    core.result(read(r"C:\S\1"), at(304));
    for number in 2..8 {
        core.result(read(&format!(r"C:\S\{number}")), at(304));
    }
    let outputs = core.result(read(r"C:\S\next"), at(304));
    assert_eq!(reports(&outputs)[0].0, request);
}

#[test]
fn a_late_result_of_a_request_given_up_still_raises_its_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1"]);
    core.tick(at(1));
    // Waits behind the file of the finding, then is read.
    later(&mut core, 2, r"C:\S\bad");
    let outputs = core.result(read(r"C:\F\1"), at(290));
    let reading = readings(&outputs)[0];
    let outputs = core.tick(at(590));
    assert_eq!(reports(&outputs).len(), 1);
    let outputs = core.analyzed(malware(r"C:\S\bad"), reading, at(591));
    assert!(reports(&outputs).is_empty());
    assert_eq!(notified(&outputs).len(), 1);
}

/// To the file system these are two files; the rules compare them as one.
const PLAIN: &str = r"C:\Demo\setup.exe";
const LONG_S: &str = "C:\\Demo\\\u{17f}etup.exe";

#[test]
fn files_that_differ_only_in_what_the_rules_ignore_do_not_share_a_reading() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    later(&mut core, 1, r"C:\Demo\first.exe");
    let (plain, _) = later(&mut core, 1, PLAIN);
    let (twin, _) = later(&mut core, 1, LONG_S);
    core.result(read(r"C:\Demo\first.exe"), at(2));

    let outputs = core.result(read(PLAIN), at(3));
    let answered: Vec<u64> = reports(&outputs).iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [plain]);
    assert_eq!(asked(&outputs), [LONG_S]);
    let outputs = core.result(malware(LONG_S), at(4));
    assert_eq!(reports(&outputs)[0].0, twin);
    assert!(reports(&outputs)[0].1.known.is_some());
}

#[test]
fn a_result_for_another_spelling_answers_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let (_, outputs) = later(&mut core, 1, PLAIN);
    let outputs = core.analyzed(read(LONG_S), readings(&outputs)[0], at(2));
    assert!(reports(&outputs).is_empty());
}

#[test]
fn an_answer_does_not_name_the_finding_of_another_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    later(&mut core, 1, PLAIN);
    let outputs = core.result(malware(PLAIN), at(2));
    assert!(reports(&outputs)[0].1.finding.is_some());

    later(&mut core, 3, LONG_S);
    let outputs = core.result(malware(LONG_S), at(4));
    assert_eq!(reports(&outputs)[0].1.finding, None);
}

#[test]
fn results_of_two_spellings_both_reach_the_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    // Two contents that are known already: one matches nothing, the other a rule.
    wanting(&mut core, 1, &[r"C:\F\clean", r"C:\F\odd"]);
    core.tick(at(1));
    core.result(
        FileAnalysis {
            sha256: Some(Sha256([100; 32])),
            ..read(r"C:\F\clean")
        },
        at(1),
    );
    let matched = AnalysisOutcome::Completed {
        yara: vec![YaraMatch {
            rule: "demo_rule".into(),
            weight: Weight::Medium,
            author: None,
        }],
    };
    core.result(
        FileAnalysis {
            sha256: Some(Sha256([101; 32])),
            outcome: matched,
            ..read(r"C:\F\odd")
        },
        at(1),
    );

    let mut two = finding(20, Level::Review);
    two.clues[0].weight = Weight::Medium;
    let file = two.files.remove(0);
    for (path, content) in [(PLAIN, 100), (LONG_S, 101)] {
        let mut file = file.clone();
        file.path = WinPath::new(path);
        file.sha256 = Some(Sha256([content; 32]));
        two.files.push(file);
    }
    let mut outputs = Vec::new();
    let known = core.accept(two, at(2), &mut outputs);
    core.give(known, at(2), at(2), &mut outputs);
    let found: Vec<_> = news(&outputs).iter().map(|summary| summary.id).collect();
    assert!(found.iter().any(|&id| id != 20), "{found:?}");
}

/// The readings that these outputs ask for.
fn readings(outputs: &[Output]) -> Vec<Reading> {
    let of = |output: &Output| match output {
        Output::Analyze { reading, .. } => Some(*reading),
        _ => None,
    };
    outputs.iter().filter_map(of).collect()
}

#[test]
fn a_reading_says_whether_somebody_asked_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\F\1";
    wanting(&mut core, 1, &[path]);
    let of_finding = readings(&core.tick(at(1)))[0];
    // Waits for the same path while the file is read for the finding.
    let (_, outputs) = later(&mut core, 2, path);
    assert!(readings(&outputs).is_empty());
    assert!(!of_finding.requested());
    let outputs = core.analyzed(read(path), of_finding, at(3));
    let asked_for = readings(&outputs)[0];
    assert!(asked_for.requested());
    // Also when it goes back with more in it.
    assert!(asked_for.with_hash_lists().requested());
    assert!(!Reading::default().requested());
}

#[test]
fn a_late_result_does_not_answer_a_later_request_for_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\S\a";
    let (_, outputs) = later(&mut core, 1, path);
    let lost = readings(&outputs)[0];
    core.tick(at(302));
    let (request, outputs) = later(&mut core, 303, path);
    let current = readings(&outputs)[0];
    let outputs = core.analyzed(read(path), lost, at(304));
    assert!(reports(&outputs).is_empty());
    let outputs = core.analyzed(malware(path), current, at(305));
    assert_eq!(reports(&outputs)[0].0, request);
}

#[test]
fn a_reading_that_nobody_asked_for_answers_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\F\1";
    wanting(&mut core, 1, &[path]);
    let outputs = core.tick(at(1));
    let of_finding = readings(&outputs)[0];
    core.analyzed(read(path), of_finding, at(2));
    let (_, outputs) = later(&mut core, 3, path);
    assert_eq!(readings(&outputs).len(), 1);
    // The host reads once more a file that was not compared while the analyzer was left alone.
    let outputs = core.analyzed(read(path), of_finding, at(4));
    assert!(reports(&outputs).is_empty());
    let outputs = core.analyzed(read(path), Reading::default(), at(4));
    assert!(reports(&outputs).is_empty());
}

#[test]
fn nothing_found_in_a_requested_file_never_reaches_the_rules() {
    for why in ["late", "expired", "given up"] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let path = r"C:\S\a";
        let (_, outputs) = later(&mut core, 1, path);
        let reading = readings(&outputs)[0];
        match why {
            // After its result was taken: the host reads the file once more.
            "late" => drop(core.analyzed(read(path), reading, at(2))),
            "expired" => drop(core.tick(at(302))),
            _ => drop(core.part_failed(Part::Analyzer, true)),
        }
        if why == "given up" {
            core.part_failed(Part::Analyzer, false);
            core.tick(at(400));
        }
        core.analyzed(read(path), reading, at(401));
        assert_eq!(core.analyses.remembered(), 0, "{why}");
    }
}

#[test]
fn the_answer_claims_only_the_sources_consulted_for_that_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\S\a";
    let not_compared = FileAnalysis {
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: "The file was not compared with YARA rules.".into(),
        },
        ..read(path)
    };
    let listed = FileAnalysis {
        known: Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        }),
        ..not_compared.clone()
    };
    // What the host says, what it found, and the two sources of the answer.
    let cases = [
        (false, read(path), (false, true)),
        (true, read(path), (true, true)),
        (false, not_compared.clone(), (false, false)),
        (true, not_compared, (true, false)),
        (false, listed, (true, false)),
    ];
    for (with_lists, analysis, expected) in cases {
        let (_, outputs) = later(&mut core, 1, path);
        let mut reading = readings(&outputs)[0];
        if with_lists {
            reading = reading.with_hash_lists();
        }
        let outputs = core.analyzed(analysis.clone(), reading, at(2));
        let report = reports(&outputs)[0].1;
        let sources = (report.hash_lists, report.yara_rules);
        assert_eq!(sources, expected, "{with_lists} {analysis:?}");
    }
    later(&mut core, 1, path);
    let outputs = core.part_failed(Part::Analyzer, true);
    let report = reports(&outputs)[0].1;
    assert_eq!((report.hash_lists, report.yara_rules), (false, false));
}

#[test]
fn what_the_list_said_of_a_file_that_then_changed_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = r"C:\S\a";
    let (_, outputs) = later(&mut core, 1, path);
    let changed = FileAnalysis {
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: "The file changed while it was analyzed.".into(),
        },
        known: Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        }),
        // Of the content that was hashed.
        ..read(path)
    };
    let reading = readings(&outputs)[0].with_hash_lists();
    let outputs = core.analyzed(changed.clone(), reading, at(2));
    let report = reports(&outputs)[0].1;
    assert_eq!(report.sha256, changed.sha256);
    assert_eq!(report.known, changed.known);
    assert!(report.not_examined.is_some());
    assert!(report.finding.is_some());
}

/// The requests given up by a tick at this second.
fn given_up(core: &mut Core, seconds: i64) -> Vec<u64> {
    let outputs = core.tick(at(seconds));
    let all = reports(&outputs).into_iter();
    all.map(|(request, report)| {
        assert_eq!(report.not_examined, Some(NotExamined::GaveUp));
        request
    })
    .collect()
}

#[test]
fn the_wait_for_a_reading_begins_when_the_reading_can() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    wanting(&mut core, 1, &[r"C:\F\1"]);
    core.tick(at(1));
    let (request, _) = later(&mut core, 2, r"C:\S\a");
    // Long behind the file of a finding, then read.
    core.result(read(r"C:\F\1"), at(600));
    assert!(given_up(&mut core, 899).is_empty());
    assert_eq!(given_up(&mut core, 900), [request]);
}

#[test]
fn a_request_whose_reading_never_begins_is_given_up_in_the_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let files: Vec<String> = (0..8).map(|number| format!(r"C:\F\{number}")).collect();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    wanting(&mut core, 1, &files);
    core.tick(at(1));
    let (request, _) = later(&mut core, 2, r"C:\S\a");
    // No file of the finding comes back, and each one given up makes room for the next.
    for seconds in [301, 601, 901, 1_201, 1_501, 1_801] {
        assert!(given_up(&mut core, seconds).is_empty(), "{seconds}");
    }
    assert_eq!(given_up(&mut core, 1_802), [request]);
}

#[test]
fn a_clock_that_goes_back_does_not_lengthen_a_wait_beyond_its_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(10_000));
    let (read_now, _) = later(&mut core, 10_000, r"C:\S\a");
    let (queued, _) = later(&mut core, 10_000, r"C:\S\b");
    assert!(given_up(&mut core, 100).is_empty());
    assert!(given_up(&mut core, 399).is_empty());
    assert_eq!(given_up(&mut core, 400), [read_now]);
    // `b` is being read since then.
    assert!(given_up(&mut core, 699).is_empty());
    assert_eq!(given_up(&mut core, 700), [queued]);
}
