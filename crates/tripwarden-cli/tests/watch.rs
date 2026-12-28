mod common;

use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use tripwarden_cli::{Exit, LinkError};
use tripwarden_core::{Level, Timestamp};
use tripwarden_protocol::{
    CheckOutcome, ClosingReason, FindingSummary, News, Page, Request, Response, State,
};

fn told(finding: FindingSummary) -> Told {
    Ok(Some(News::Finding(finding)))
}

fn newer(mut finding: FindingSummary, revision: u64) -> FindingSummary {
    finding.revision = revision;
    finding.last_at = Timestamp(finding.last_at.0 + 1000 * revision as i64);
    finding
}

fn watching(findings: &[FindingSummary], news: impl IntoIterator<Item = Told>) -> Fake {
    let fake = Fake::default();
    fake.0.borrow_mut().findings = findings.to_vec();
    fake.0.borrow_mut().news = news.into_iter().collect();
    fake
}

/// The events of a `watch --json`, as `(event, id, revision)`.
fn events(out: &str) -> Vec<(String, Option<u64>, Option<u64>)> {
    lines(out)
        .iter()
        .map(|line| {
            let data = &line["data"];
            (
                data["event"].as_str().unwrap_or("error").to_owned(),
                data["finding"]["id"].as_u64(),
                data["finding"]["revision"].as_u64(),
            )
        })
        .collect()
}

fn findings(out: &str) -> Vec<(u64, u64)> {
    events(out)
        .into_iter()
        .filter_map(|(_, id, revision)| Some((id?, revision?)))
        .collect()
}

#[test]
fn it_subscribes_then_lists_and_tells_each_thing_once() {
    let one = summary(1, Level::High, State::Open);
    let two = newer(summary(2, Level::Review, State::Open), 4);
    let news = [
        // Sent before the list was made, and so already in it or older than it.
        told(one.clone()),
        told(newer(summary(2, Level::Review, State::Open), 3)),
        told(newer(one.clone(), 2)),
        told(newer(one.clone(), 2)),
        told(summary(3, Level::Info, State::Open)),
    ];
    let closed = summary(9, Level::High, State::Resolved);
    let fake = watching(&[two.clone(), closed, one.clone()], news);
    let (out, exit) = ran("watch --json --for 2", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(findings(&out), [(2, 4), (1, 1), (1, 2), (3, 1)]);
    let names: Vec<String> = events(&out).into_iter().map(|event| event.0).collect();
    assert_eq!(
        names,
        [
            "status", "finding", "finding", "listed", "finding", "finding"
        ]
    );
    assert_eq!(
        lines(&out)[3]["data"],
        json!({"event": "listed", "findings": 2, "truncated": false})
    );
    let asked = fake.asked();
    let at = |wanted: fn(&Request) -> bool| asked.iter().position(wanted).unwrap();
    assert!(at(|r| *r == Request::Subscribe) < at(|r| matches!(r, Request::Findings { .. })));
}

#[test]
fn a_change_that_looks_older_but_is_later_is_still_told() {
    // The service can lose the last versions it could not save.
    let one = newer(summary(1, Level::High, State::Open), 5);
    let mut again = newer(summary(1, Level::High, State::Open), 3);
    again.last_at = Timestamp(one.last_at.0 + 60_000);
    let fake = watching(&[one], [told(again)]);
    let (out, _) = ran("watch --json --for 1", &fake);
    assert_eq!(findings(&out), [(1, 5), (1, 3)]);
}

#[test]
fn a_person_reads_the_same_lines_as_findings() {
    let mut ended = check(CheckOutcome::Complete, 7, 3, 2);
    ended.number = 4;
    let mut off = status();
    off.protecting = false;
    let news = [
        Ok(Some(News::Status(status()))),
        Ok(Some(News::Status(off))),
        Ok(Some(News::CheckProgress { done: 1, total: 2 })),
        Ok(Some(News::CheckEnded(ended))),
        told(summary(2, Level::Review, State::Resolved)),
        told(summary(1, Level::High, State::Resolved)),
    ];
    let fake = watching(&[summary(1, Level::High, State::Open)], news);
    let (out, _) = ran("watch --for 1", &fake);
    assert_eq!(
        out,
        "status: protecting yes, observe only no, parts not working: none\n\
         1\tHigh\tOpen\t2023-11-14 22:14:20 UTC\tUnsignedUnusualFolder\n\
         open findings: 1\n\
         status: protecting no, observe only no, parts not working: none\n\
         check ended: 7 items examined, 3 not examined, at least 2 files still to be analyzed\n\
         1\tHigh\tResolved\t2023-11-14 22:14:20 UTC\tUnsignedUnusualFolder\n"
    );
}

#[test]
fn the_level_leaves_lesser_findings_out() {
    let fake = watching(
        &[summary(1, Level::Info, State::Open)],
        [
            told(summary(2, Level::Review, State::Open)),
            told(summary(3, Level::High, State::Open)),
        ],
    );
    let (out, _) = ran("watch --json --level high --for 1", &fake);
    assert_eq!(findings(&out), [(3, 1)]);
}

#[test]
fn until_finding_ends_at_the_first_open_one() {
    // One that is there already, after the whole list.
    let list = [
        summary(2, Level::High, State::Open),
        summary(1, Level::High, State::Open),
    ];
    let fake = watching(&list, [told(summary(3, Level::High, State::Open))]);
    let (out, exit) = ran("watch --json --until-finding", &fake);
    assert_eq!(exit, Exit::Found);
    assert_eq!(findings(&out), [(2, 1), (1, 1)]);

    // One that appears; a resolved one and a lesser one do not end it.
    let news = [
        told(summary(1, Level::High, State::Resolved)),
        told(summary(2, Level::Info, State::Open)),
        told(summary(3, Level::Review, State::SetAside)),
        told(summary(4, Level::High, State::Open)),
    ];
    let fake = watching(&[], news);
    let (out, exit) = ran("watch --json --until-finding --level review", &fake);
    assert_eq!(exit, Exit::Found);
    assert_eq!(findings(&out), [(3, 1)]);

    let fake = watching(&[], []);
    assert_eq!(ran("watch --until-finding --for 1", &fake).1, Exit::Done);
}

#[test]
fn without_a_service_at_the_start_it_does_not_wait() {
    let fake = Fake::default();
    fake.0.borrow_mut().connections = [Err(LinkError::NotRunning)].into();
    let (out, exit) = ran("watch --json", &fake);
    assert_eq!(exit, Exit::Unreachable);
    assert_eq!(document(&out)["error"]["code"], "service_not_running");
    assert_eq!(fake.1.passed.get(), Duration::ZERO);

    fake.0.borrow_mut().connections = [Err(LinkError::NotRunning)].into();
    let (out, exit) = ran("watch", &fake);
    assert_eq!(
        (out.as_str(), exit),
        ("error: the service is not running\n", Exit::Unreachable)
    );
}

fn lost() -> Told {
    Err(LinkError::Lost("gone".to_owned()))
}

#[test]
fn a_lost_connection_is_tried_again_and_what_changed_is_listed() {
    let one = summary(1, Level::High, State::Open);
    let two = summary(2, Level::High, State::Open);
    let fake = watching(&[two.clone(), one.clone()], [lost()]);
    let changed = vec![
        summary(4, Level::High, State::SetAside),
        summary(3, Level::High, State::Resolved),
        two,
        newer(one, 2),
    ];
    fake.0.borrow_mut().connections = [
        Ok(()),
        Err(LinkError::NotRunning),
        Err(LinkError::NotRunning),
        Ok(()),
    ]
    .into();
    // The second time the list is what happened meanwhile.
    let page = |items: &[FindingSummary]| Ok(Response::Findings(common::page(items.to_vec())));
    fake.0.borrow_mut().answers = [
        Ok(Response::Done),
        Ok(Response::Status(status())),
        page(&[
            summary(2, Level::High, State::Open),
            summary(1, Level::High, State::Open),
        ]),
    ]
    .into();
    fake.0.borrow_mut().findings = changed;
    let (out, exit) = ran("watch --json --for 30", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(findings(&out), [(2, 1), (1, 1), (4, 1), (1, 2)]);
    let waits: Vec<Value> = lines(&out)
        .iter()
        .filter(|line| line["data"]["event"] == "connection_lost")
        .map(|line| line["data"]["retry_in_seconds"].clone())
        .collect();
    assert_eq!(waits, [1, 2, 4]);
    let names: Vec<String> = events(&out).into_iter().map(|event| event.0).collect();
    assert!(names.contains(&"reconnected".to_owned()), "{names:?}");
    assert_eq!(fake.0.borrow().connected, 2);
}

#[test]
fn the_waits_grow_to_a_limit_and_an_end_while_away_is_not_a_success() {
    let fake = watching(&[], [lost()]);
    let mut connections = vec![Ok(())];
    connections.extend((0..20).map(|_| Err(LinkError::NotRunning)));
    fake.0.borrow_mut().connections = connections.into();
    let (out, exit) = ran("watch --json --for 100", &fake);
    assert_eq!(exit, Exit::Unreachable);
    let waits: Vec<u64> = lines(&out)
        .iter()
        .filter_map(|line| line["data"]["retry_in_seconds"].as_u64())
        .collect();
    assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
    assert!(fake.1.passed.get() < Duration::from_secs(101));
}

#[test]
fn a_service_that_keeps_closing_is_not_hammered() {
    let fake = watching(
        &[],
        (0..1000).map(|_| Ok(Some(News::Closing(ClosingReason::TooMuchNews)))),
    );
    ran("watch --json --for 60", &fake);
    let connected = fake.0.borrow().connected;
    assert!((2..=8).contains(&connected), "{connected}");
}

#[test]
fn another_version_after_a_restart_ends_it() {
    let fake = watching(&[], [lost()]);
    let version = LinkError::VersionMismatch { ours: 8, theirs: 9 };
    fake.0.borrow_mut().connections = [Ok(()), Err(version)].into();
    let (out, exit) = ran("watch --json", &fake);
    assert_eq!(exit, Exit::Unreachable);
    assert_eq!(
        lines(&out).last().unwrap()["error"]["code"],
        "version_mismatch"
    );
}

#[test]
fn a_flood_is_cut_counted_and_does_not_hide_higher_findings() {
    let mut news: Vec<Told> = (10..5_010)
        .map(|id| told(summary(id, Level::Info, State::Open)))
        .collect();
    news.push(told(summary(5_010, Level::High, State::Open)));
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 60", &fake);
    let said = lines(&out);
    assert!(said.len() < 200, "{}", said.len());
    assert!(findings(&out).contains(&(5_010, 1)));
    let shown = findings(&out).len() as u64;
    let left: u64 = said
        .iter()
        .filter_map(|line| line["data"]["info"].as_u64())
        .sum();
    assert_eq!(shown + left, 5_001);

    // Also the last window says what it left out.
    let news = (10..1_010).map(|id| told(summary(id, Level::Info, State::Open)));
    let fake = watching(&[], news);
    let (out, _) = ran("watch --for 3", &fake);
    assert!(
        out.contains("left out to keep up: 0 high, 0 review, 950 information, 0 other"),
        "{out}"
    );
}

/// How many of each level the `left_out` lines say, one line after the other.
fn left_out(out: &str) -> Vec<[u64; 3]> {
    let count = |line: &serde_json::Value| {
        ["high", "review", "info"].map(|level| line["data"][level].as_u64().unwrap())
    };
    let said = lines(out);
    let left = said
        .iter()
        .filter(|line| line["data"]["event"] == "left_out");
    left.map(count).collect()
}

#[test]
fn a_finding_that_changes_often_is_left_out_once() {
    let review = |id| summary(id, Level::Review, State::Open);
    let fill = |from: u64| (from..from + 50).map(move |id| told(review(id)));
    // Over the share of the window, then in the next one, where others come first.
    let mut news: Vec<Told> = fill(100).collect();
    news.extend((1..=20).map(|revision| told(newer(review(7), revision))));
    news.extend(a_while());
    news.extend(fill(200));
    news.extend((21..=40).map(|revision| told(newer(review(7), revision))));
    news.push(told(review(8)));
    news.extend(a_while());
    // Written at last: leaving it out after that is something else to say.
    news.push(told(newer(review(7), 41)));
    news.extend(fill(300));
    news.push(told(newer(review(7), 42)));
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 60", &fake);
    // The last window is one short of room for its fifty, because of the one written.
    assert_eq!(left_out(&out), [[0, 1, 0], [0, 1, 0], [0, 2, 0]], "{out}");
}

#[test]
fn a_finding_left_out_that_gets_worse_is_counted_at_its_level() {
    // The twenty thousand places for high findings that wait are taken.
    let mut news = highs(20_300);
    let at = |level, revision| told(newer(summary(90_000, level, State::Open), revision));
    news.extend((30_000..30_050).map(|id| told(summary(id, Level::Info, State::Open))));
    news.extend([at(Level::Info, 1), at(Level::Info, 2), at(Level::High, 3)]);
    news.extend([at(Level::High, 4), at(Level::Info, 5)]);
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 25", &fake);
    let sum = |level: usize| -> u64 { left_out(&out).iter().map(|left| left[level]).sum() };
    let highs = findings(&out).iter().filter(|f| f.0 <= 20_300).count() as u64;
    assert_eq!(sum(2), 1, "{:?}", left_out(&out));
    assert_eq!(highs + sum(0), 20_301);
}

#[test]
fn a_reader_that_went_away_and_ctrl_c_end_it() {
    use tripwarden_cli::{Around, Parsed, parse, run};

    struct Head(usize);
    impl std::io::Write for Head {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(1)
                .ok_or(std::io::ErrorKind::BrokenPipe)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let news = (10..100).map(|id| told(summary(id, Level::High, State::Open)));
    let fake = watching(&[], news);
    let Ok(Parsed::Run(invocation)) = parse(&args("watch --json")) else {
        panic!("a command");
    };
    let around = Around {
        elevated: false,
        clock: &*fake.1,
        interrupted: &|| false,
        tree: &*fake.2,
    };
    let exit = run(&invocation, || fake.connect(), &around, &mut Head(3));
    assert_eq!(exit, Some(Ok(Exit::Done)));
    assert!(fake.0.borrow().news.len() > 80);

    let fake = watching(&[], []);
    let interrupted = || true;
    assert_eq!(ran_as("watch", &fake, false, &interrupted).1, Exit::Done);
}

#[test]
fn reads_its_options() {
    use tripwarden_cli::{Parsed, Task, Watch, parse};
    let Ok(Parsed::Run(invocation)) = parse(&args("watch --level review --for 5 --until-finding"))
    else {
        panic!("a command");
    };
    let wanted = Watch {
        level: Level::Review,
        for_seconds: Some(5),
        until_finding: true,
    };
    assert_eq!(invocation.task, Task::Watch(wanted));
    for (line, why) in [
        ("watch --for 0", "at least 1"),
        ("watch --for soon", "not a number"),
        ("watch --level low", "neither info, review nor high"),
        ("findings --until-finding", "unknown argument"),
        ("watch 3", "wrong number"),
    ] {
        let message = parse(&args(line)).unwrap_err().message;
        assert!(message.contains(why), "{line}: {message}");
    }
}

#[test]
fn it_stops_when_it_can_no_longer_write() {
    use std::io::ErrorKind;
    use tripwarden_cli::{Around, Parsed, parse, run};
    struct Broken(ErrorKind);
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    for (kind, wanted) in [
        (ErrorKind::BrokenPipe, Exit::Done),
        (ErrorKind::StorageFull, Exit::Failed),
    ] {
        let fake = Fake::default();
        let Ok(Parsed::Run(invocation)) = parse(&common::args("watch")) else {
            panic!("a command");
        };
        let around = Around {
            elevated: false,
            clock: &*fake.1,
            interrupted: &|| false,
            tree: &*fake.2,
        };
        let exit = run(&invocation, || fake.connect(), &around, &mut Broken(kind));
        assert_eq!(exit, Some(Ok(wanted)));
        assert!(fake.1.passed.get().as_secs() < 1);
    }
}

fn first_page(level: Level) -> Response {
    Response::Findings(Page {
        items: vec![summary(5, level, State::Open)],
        next: Some(5),
    })
}

#[test]
fn a_list_that_is_cut_does_not_end_well() {
    let fake = Fake::answering([
        Response::Done,
        Response::Status(status()),
        first_page(Level::Info),
        first_page(Level::Info),
    ]);
    let (_, exit) = ran("watch --json --level high --until-finding --for 2", &fake);
    assert_eq!(exit, Exit::CheckIncomplete);
}

#[test]
fn what_was_listed_before_an_error_is_told_and_counts() {
    for failing in [
        Err(LinkError::Lost("gone".to_owned())),
        // Trying again cannot help after this one.
        Ok(Response::Done),
    ] {
        let fake = Fake::default();
        fake.0.borrow_mut().answers = [
            Ok(Response::Done),
            Ok(Response::Status(status())),
            Ok(first_page(Level::High)),
            failing,
        ]
        .into();
        let (out, exit) = ran("watch --json --until-finding --for 60", &fake);
        assert_eq!(exit, Exit::Found, "{out}");
        assert!(findings(&out).contains(&(5, 1)), "{out}");
    }
}

fn high(id: u64) -> FindingSummary {
    summary(id, Level::High, State::Open)
}

/// The news of this many high findings, numbered from 1.
fn highs(count: u64) -> Vec<Told> {
    (1..=count).map(|id| told(high(id))).collect()
}

/// Longer than a window of lines: each of these takes a millisecond to read.
fn a_while() -> impl Iterator<Item = Told> {
    (0..11_000).map(|_| Ok(None))
}

#[test]
fn high_findings_over_the_limit_of_lines_are_told_when_there_is_room() {
    let fake = watching(&[], highs(120));
    let (out, _) = ran("watch --json --for 60", &fake);
    let wanted: Vec<(u64, u64)> = (1..=120).map(|id| (id, 1)).collect();
    assert_eq!(findings(&out), wanted);
    assert!(!out.contains("left_out"), "{out}");
}

#[test]
fn a_high_finding_that_waits_is_told_once_as_it_was_last() {
    let mut news = highs(50);
    let mut ended = newer(high(51), 3);
    ended.state = State::Resolved;
    news.extend([told(high(51)), told(newer(high(51), 2)), told(ended)]);
    // Told again as it was: nothing new.
    news.extend([told(newer(high(52), 2)), told(newer(high(52), 2))]);
    news.extend(a_while());
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 60", &fake);
    let late: Vec<(u64, u64)> = findings(&out).into_iter().filter(|f| f.0 > 50).collect();
    assert_eq!(late, [(51, 3), (52, 2)]);
}

#[test]
fn a_high_finding_that_waits_goes_before_lesser_ones() {
    let lesser = || told(summary(90, Level::Info, State::Open));
    // In the next window, and in the list after a connection that was lost.
    let mut news = highs(51);
    news.extend(a_while());
    news.push(lesser());
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 60", &fake);
    let ids: Vec<u64> = findings(&out).iter().map(|f| f.0).collect();
    assert_eq!(ids[50..], [51, 90], "{out}");
}

#[test]
fn a_high_finding_that_still_waits_is_told_at_the_end() {
    for line in ["watch --json --for 3", "watch --json --for 60"] {
        let mut news = highs(60);
        // The command ends by itself, or because trying again cannot help.
        if line.ends_with("60") {
            news.push(Ok(Some(News::Closing(ClosingReason::TooMuchNews))));
        }
        let fake = watching(&[], news);
        if line.ends_with("60") {
            let version = LinkError::VersionMismatch { ours: 8, theirs: 9 };
            fake.0.borrow_mut().connections = [Ok(()), Err(version)].into();
        }
        let (out, _) = ran(line, &fake);
        assert_eq!(findings(&out).len(), 60, "{line}: {out}");
    }
}

#[test]
fn a_pipe_that_is_not_of_the_service_is_not_tried_again() {
    let fake = watching(&[], [lost()]);
    fake.0.borrow_mut().connections = [Ok(()), Err(LinkError::NotTheService)].into();
    let (out, exit) = ran("watch --json --for 600", &fake);
    assert_eq!(exit, Exit::Unreachable);
    assert_eq!(
        lines(&out).last().unwrap()["error"]["code"],
        "not_the_service"
    );
    assert!(fake.1.passed.get() < Duration::from_secs(5));
}

#[test]
fn a_high_finding_that_waits_goes_before_what_is_listed_after_a_reconnection() {
    let mut news = highs(51);
    news.push(lost());
    let fake = watching(&[summary(90, Level::Info, State::Open)], news);
    fake.0.borrow_mut().answers = [
        Ok(Response::Done),
        Ok(Response::Status(status())),
        Ok(Response::Findings(page(Vec::new()))),
    ]
    .into();
    // Away for longer than a window.
    let away = (0..4).map(|_| Err(LinkError::NotRunning));
    fake.0.borrow_mut().connections = std::iter::once(Ok(())).chain(away).collect();
    let (out, _) = ran("watch --json --for 60", &fake);
    let ids: Vec<u64> = findings(&out).iter().map(|f| f.0).collect();
    assert_eq!(ids[50..], [51, 90], "{out}");
}

#[test]
fn only_so_many_high_findings_wait() {
    let fake = watching(&[], highs(25_000));
    let (out, _) = ran("watch --json --for 60", &fake);
    let left: u64 = lines(&out)
        .iter()
        .filter_map(|line| line["data"]["high"].as_u64())
        .sum();
    // Those that came first are told: whoever makes more cannot push them out.
    let ids: Vec<u64> = findings(&out).iter().map(|f| f.0).collect();
    let first: Vec<u64> = (1..=ids.len() as u64).collect();
    assert!(ids == first, "the first are not all there");
    assert!(ids.len() >= 20_000 && left > 0, "{} told", ids.len());
    // What does not wait is counted, not forgotten.
    assert_eq!(ids.len() as u64 + left, 25_000);
}

#[test]
fn only_so_many_findings_left_out_are_remembered() {
    let info = |id| summary(id, Level::Info, State::Open);
    // Beyond the limit a change counts again: too many are said, never too few.
    let mut news: Vec<Told> = (0..20_500).map(|id| told(info(id))).collect();
    news.push(told(newer(info(50), 2)));
    news.push(told(newer(info(20_499), 2)));
    let fake = watching(&[], news);
    let (out, _) = ran("watch --json --for 25", &fake);
    let left: u64 = left_out(&out).iter().map(|left| left[2]).sum();
    assert_eq!(findings(&out).len() as u64 + left, 20_501);
}
