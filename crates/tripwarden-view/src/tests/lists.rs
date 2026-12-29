use tripwarden_core::{
    Action, IgnoreEntry, IgnoreScope, Level, RuleId, Sha256, Timestamp, WinPath,
};
use tripwarden_protocol::{
    ErrorCode, Failure, IgnoredItem, Outcome, QuarantinedItem, Request, Run, State, Step,
};

use super::service::{Service, autostart, remove_exclusion};
use super::*;

fn is_history(request: &Request) -> bool {
    matches!(request, Request::History { .. })
}

fn run(number: u64, steps: usize) -> Run {
    let step = Step {
        action: remove_exclusion(".exe"),
        outcome: Some(Outcome::Done),
        can_undo: true,
        undone: false,
    };
    Run {
        run: number,
        finding: 7,
        at: Timestamp(START),
        steps: vec![step; steps],
    }
}

fn item(number: u64, path: &str) -> QuarantinedItem {
    QuarantinedItem {
        item: number,
        at: Timestamp(START),
        finding: 7,
        path: WinPath::new(path),
        sha256: Sha256([1; 32]),
        size: 2_048,
    }
}

fn with_runs(count: u64) -> Service {
    let mut service = Service::new();
    service.runs = (1..=count).map(|number| run(number, 1)).collect();
    service
}

fn runs(bench: &Bench) -> Vec<u64> {
    let rows = bench.model.history().rows;
    rows.iter().map(|row| row.run).collect()
}

#[test]
fn a_list_is_read_when_its_page_is_shown() {
    let mut service = with_runs(3);
    service
        .quarantine
        .push(item(5, r"C:\Users\giulia\Downloads\demo.exe"));
    let mut bench = Bench::window(service);
    let is_list = |request: &Request| {
        is_history(request)
            || matches!(
                request,
                Request::QuarantineList { .. } | Request::IgnoredItems { .. }
            )
    };
    assert_eq!(bench.count(is_list), 0);
    assert!(bench.model.history().loading);
    bench.show(Tab::History);
    assert_eq!(bench.count(is_list), 1);
    assert_eq!(runs(&bench), [3, 2, 1]);
    bench.show(Tab::Quarantine);
    let row = &bench.model.quarantine().rows[0];
    // The user looks for this file: its name and its place are the real ones.
    assert_eq!(row.name, "demo.exe");
    assert_eq!(row.path, r"C:\Users\giulia\Downloads\demo.exe");
    assert_eq!((&*row.when, &*row.size), ("today, 19:00", "2.0 KB"));
    let restore = UserAct::Decide(Decision::Restore { item: 5 });
    assert_eq!(row.restore.press, Ok(restore));
    bench.show(Tab::Ignored);
    let view = bench.model.ignored();
    assert_eq!(view.note.as_deref(), Some("Nothing is being ignored."));
    let sent = bench.sent.len();
    bench.show(Tab::Settings);
    bench.wait(600 * SECOND);
    assert_eq!(bench.sent.len(), sent);
}

#[test]
fn a_list_is_not_read_again_more_than_every_two_seconds_and_stays_meanwhile() {
    let mut bench = Bench::window(with_runs(3));
    bench.show(Tab::History);
    bench.service.runs.push(run(4, 1));
    for _ in 0..20 {
        bench.input(Input::DecisionOver);
        bench.show(Tab::History);
    }
    bench.wait(2 * SECOND - 1);
    assert_eq!(bench.count(is_history), 1);
    assert_eq!(runs(&bench), [3, 2, 1]);
    bench.held = true;
    bench.wait(1);
    assert_eq!(bench.count(is_history), 2);
    assert_eq!(
        runs(&bench),
        [3, 2, 1],
        "the old rows stay until the new ones are here"
    );
    assert!(!bench.model.history().loading);
    // What changes while it is being read is asked for again after.
    bench.input(Input::DecisionOver);
    bench.answer_held();
    assert_eq!(runs(&bench), [4, 3, 2, 1]);
    bench.wait(60 * SECOND);
    assert_eq!(bench.count(is_history), 3);
}

#[test]
fn the_history_follows_the_findings_that_close() {
    let mut service = with_runs(1);
    let id = service.add(Level::High, START);
    let mut bench = Bench::window(service);
    bench.show(Tab::History);
    bench.wait(5 * SECOND);
    bench.service.runs.push(run(2, 1));
    let news = bench.service.close(id, State::Resolved);
    bench.news(news);
    assert_eq!(runs(&bench), [2, 1]);
    // While its page is not shown nothing is asked.
    bench.show(Tab::Findings);
    let before = bench.count(is_history);
    bench.input(Input::DecisionOver);
    bench.wait(10 * SECOND);
    assert_eq!(bench.count(is_history), before);
}

#[test]
fn the_answer_for_a_page_that_was_left_is_dropped() {
    let mut bench = Bench::window(with_runs(3));
    bench.held = true;
    bench.show(Tab::History);
    bench.show(Tab::Settings);
    bench.answer_held();
    assert!(runs(&bench).is_empty() && bench.model.history().loading);
    bench.wait(5 * SECOND);
    bench.show(Tab::History);
    assert_eq!(runs(&bench), [3, 2, 1]);
}

#[test]
fn the_rest_of_a_list_comes_when_asked_for_to_a_limit() {
    let mut bench = Bench::window(with_runs(2_500));
    bench.compares = false;
    bench.show(Tab::History);
    assert_eq!(runs(&bench).len(), 100);
    let mut asked = 1;
    while let Some(more) = bench.model.history().more.button {
        assert_eq!(more.press, Ok(UserAct::LoadMore(List::History)));
        bench.user(UserAct::LoadMore(List::History));
        bench.wait(SECOND);
        asked += 1;
        assert_eq!(bench.count(is_history), asked);
    }
    let all: Vec<u64> = (501..=2_500).rev().collect();
    assert_eq!(runs(&bench), all);
    assert!(bench.model.history().more.note.is_some());

    // Read again, it goes as far as before, and shows nothing half read.
    bench.service.runs.push(run(2_501, 1));
    bench.held = true;
    bench.show(Tab::History);
    bench.wait(SECOND);
    for _ in 0..19 {
        bench.release();
        bench.flush();
        bench.wait(SECOND);
        assert_eq!(runs(&bench), all);
    }
    bench.answer_held();
    assert_eq!(runs(&bench)[0], 2_501);
    assert_eq!(runs(&bench).len(), 2_000);
}

#[test]
fn a_list_that_cannot_be_read_keeps_its_rows_and_is_tried_again() {
    let mut bench = Bench::window(with_runs(3));
    bench.show(Tab::History);
    let error = Response::Error(ErrorCode::Internal);
    bench.service.instead.push((is_history, error));
    bench.wait(3 * SECOND);
    bench.show(Tab::History);
    let view = bench.model.history();
    assert_eq!(view.rows.len(), 3);
    assert!(view.note.unwrap().contains("could not be read"));
    let before = bench.count(is_history);
    bench.wait(60 * SECOND);
    let tries = bench.count(is_history) - before;
    assert!((3..=6).contains(&tries), "{tries} tries in a minute");
    bench.service.instead.clear();
    bench.wait(30 * SECOND);
    assert_eq!(bench.model.history().note, None);
}

#[test]
fn a_list_whose_pages_go_nowhere_ends() {
    let page = tripwarden_protocol::Page {
        items: vec![run(9, 1); 400],
        next: Some(9),
    };
    let mut bench = Bench::window(Service::new());
    let answer = Response::History(page);
    bench.service.instead.push((is_history, answer));
    bench.show(Tab::History);
    for _ in 0..5 {
        bench.user(UserAct::LoadMore(List::History));
        bench.wait(5 * SECOND);
    }
    assert!(runs(&bench).len() <= 200);
    assert!(bench.count(is_history) <= 2);
    assert!(bench.model.history().more.button.is_none());
}

#[test]
fn a_run_says_how_each_step_ended_and_what_can_be_undone() {
    let mut whole = run(1, 4);
    whole.steps[0].undone = true;
    whole.steps[1].outcome = None;
    whole.steps[1].can_undo = false;
    whole.steps[2].outcome = Some(Outcome::Failed(Failure::Other(-5)));
    whole.steps[2].action = Action::RemoveAutostart(autostart("Demo"));
    whole.steps[3].action = Action::Quarantine {
        path: WinPath {
            text: format!(r"C:\{}\demo.exe", "a".repeat(5_000)),
            lossy: true,
        },
        sha256: Sha256([1; 32]),
    };
    let mut service = Service::new();
    service.runs = vec![whole, run(2, 180)];
    let mut bench = Bench::window(service);
    bench.show(Tab::History);
    let rows = bench.model.history().rows;
    let first = &rows[1];
    assert_eq!(first.title, "4 actions for finding 7");
    let steps = &first.steps;
    assert_eq!((&*steps[0].outcome, &steps[0].undo), ("undone", &None));
    assert!(steps[1].outcome.contains("not known") && steps[1].undo.is_none());
    assert_eq!(steps[2].text, "Remove the automatic start: Demo");
    assert_eq!(steps[2].outcome, "not done: Windows error -5");
    let enormous = &steps[3].text;
    assert!(enormous.contains("characters left out") && enormous.contains("demo.exe"));
    assert!(enormous.contains("cannot be read") && enormous.chars().count() < 500);
    let undo = |run, steps| Ok(UserAct::Decide(Decision::Undo { run, steps }));
    assert_eq!(steps[3].undo.as_ref().unwrap().press, undo(1, vec![3]));
    let all = first.undo.as_ref().unwrap();
    assert_eq!(
        (&*all.text, &all.press),
        ("Undo all 2", &undo(1, vec![2, 3]))
    );

    let second = &rows[0];
    assert_eq!(
        (&*second.title, second.steps.len()),
        ("180 actions for finding 7", 150)
    );
    assert_eq!(
        second.left_out.as_deref(),
        Some("30 more actions are not shown.")
    );
    let many = second.undo.as_ref().unwrap();
    let press = undo(2, (0..150).collect());
    assert_eq!((&*many.text, &many.press), ("Undo the first 150", &press));

    // Once those are undone the others can be, also where they are not shown.
    let run = &mut bench.service.runs[1];
    run.steps[..179]
        .iter_mut()
        .for_each(|step| step.undone = true);
    bench.wait(5 * SECOND);
    bench.input(Input::DecisionOver);
    let rows = bench.model.history().rows;
    assert_eq!(rows[0].undo.as_ref().unwrap().press, undo(2, vec![179]));
}

#[test]
fn what_is_ignored_says_what_which_and_for_which_reason() {
    let mut service = Service::new();
    service.ignored.push(IgnoredItem {
        item: 4,
        added: Timestamp(START),
        entry: IgnoreEntry {
            rule: RuleId::AutostartUnsigned,
            scope: IgnoreScope::Autostart(autostart("Demo")),
        },
    });
    let mut bench = Bench::window(service);
    bench.show(Tab::Ignored);
    let row = &bench.model.ignored().rows[0];
    assert_eq!((&*row.what, &*row.which), ("This automatic start", "Demo"));
    assert_eq!(row.rule, "An unsigned program starts by itself");
    let unignore = UserAct::Decide(Decision::Unignore { item: 4 });
    assert_eq!(row.remove.press, Ok(unignore));
}

#[test]
fn another_language_has_the_rows_read_again() {
    let mut bench = Bench::window(with_runs(1));
    bench.show(Tab::History);
    bench.wait(5 * SECOND);
    bench.held = true;
    bench.input(Input::Reader(context(Language::Italian)));
    let text = |bench: &Bench| bench.model.history().rows[0].steps[0].text.clone();
    assert!(text(&bench).starts_with("Have Defender"));
    bench.answer_held();
    assert!(text(&bench).starts_with("Far ricontrollare"));
    // Left meanwhile, it is read again when it is shown.
    bench.show(Tab::Settings);
    bench.input(Input::Reader(context(Language::English)));
    bench.wait(5 * SECOND);
    bench.show(Tab::History);
    assert!(text(&bench).starts_with("Have Defender"));
}

#[test]
fn a_setting_is_turned_to_what_it_is_not() {
    use tripwarden_protocol::Setting;
    let mut bench = Bench::new(Kind::Window);
    let settings = bench.model.settings().settings;
    assert_eq!(settings.len(), 4);
    assert!(
        settings
            .iter()
            .all(|one| one.on.is_none() && one.button.press.is_err())
    );
    bench.input(Input::Woken);
    let view = bench.model.settings();
    let observe = &view.settings[0];
    assert_eq!(
        (observe.on, &*observe.button.text),
        (Some(false), "Turn on")
    );
    let turn = |setting| Ok(UserAct::Decide(Decision::Set(setting)));
    assert_eq!(observe.button.press, turn(Setting::ObserveOnly(true)));
    let hashes = &view.settings[2];
    assert_eq!((hashes.on, &*hashes.button.text), (Some(true), "Turn off"));
    assert_eq!(hashes.button.press, turn(Setting::HashLists(false)));
    assert_eq!(view.limits.len(), 3);
}

#[test]
fn the_page_of_the_findings_counts_what_there_is_to_look_at() {
    let mut service = Service::new();
    service.add(Level::High, START);
    service.add(Level::Review, START);
    service.add(Level::Info, START);
    let bench = Bench::window(service);
    let pages = bench.model.labels().pages;
    let counts: Vec<Option<u32>> = pages.iter().map(|page| page.count).collect();
    assert_eq!(counts, [Some(2), None, None, None, None]);
}
