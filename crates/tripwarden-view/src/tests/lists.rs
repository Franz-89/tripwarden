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

fn is_reading(bench: &Bench) -> bool {
    bench.model.history().note.as_deref() == Some("Reading…")
}

fn runs(bench: &Bench) -> Vec<u64> {
    ids(&bench.model.history().cards)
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
    assert!(is_reading(&bench));
    bench.show(Page::History);
    assert_eq!(bench.count(is_list), 1);
    assert_eq!(runs(&bench), [3, 2, 1]);
    bench.show(Page::Quarantine);
    let card = bench.model.quarantine().cards.remove(0);
    // The user looks for this file: its name and its place are the real ones.
    assert_eq!((&*card.title, &*card.when), ("demo.exe", "today, 19:00"));
    let path = r"C:\Users\giulia\Downloads\demo.exe";
    assert_eq!(card.path.as_deref(), Some(path));
    assert_eq!(card.summary, "From finding 7. 2.0 KB");
    assert_eq!(labels(&card), ["Restore", "Delete", "Details"]);
    let restore = bench.press(Page::Quarantine, 5, "Restore");
    assert_eq!(restore, Some(Decision::Restore { item: 5 }));
    let delete = bench.press(Page::Quarantine, 5, "Delete");
    assert_eq!(delete, Some(Decision::Delete { item: 5 }));
    bench.show(Page::Ignored);
    let note = bench.model.ignored().note;
    assert_eq!(note.as_deref(), Some("You are not ignoring anything."));
    let sent = bench.sent.len();
    bench.show(Page::Settings);
    bench.wait(600 * SECOND);
    assert_eq!(bench.sent.len(), sent);
}

#[test]
fn a_list_is_not_read_again_more_than_every_two_seconds_and_stays_meanwhile() {
    let mut bench = Bench::window(with_runs(3));
    bench.show(Page::History);
    bench.service.runs.push(run(4, 1));
    for _ in 0..20 {
        bench.input(Input::DecisionOver);
        bench.show(Page::History);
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
    assert!(!is_reading(&bench));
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
    bench.show(Page::History);
    bench.wait(5 * SECOND);
    bench.service.runs.push(run(2, 1));
    let news = bench.service.close(id, State::Resolved);
    bench.news(news);
    assert_eq!(runs(&bench), [2, 1]);
    // While its page is not shown nothing is asked.
    bench.show(Page::Findings);
    let before = bench.count(is_history);
    bench.input(Input::DecisionOver);
    bench.wait(10 * SECOND);
    assert_eq!(bench.count(is_history), before);
}

#[test]
fn the_answer_for_a_page_that_was_left_is_dropped() {
    let mut bench = Bench::window(with_runs(3));
    bench.held = true;
    bench.show(Page::History);
    bench.show(Page::Settings);
    bench.answer_held();
    assert!(runs(&bench).is_empty() && is_reading(&bench));
    bench.wait(5 * SECOND);
    bench.show(Page::History);
    assert_eq!(runs(&bench), [3, 2, 1]);
}

#[test]
fn the_rest_of_a_list_comes_when_asked_for_to_a_limit() {
    let mut bench = Bench::window(with_runs(2_500));
    bench.compares = false;
    bench.show(Page::History);
    assert_eq!(runs(&bench).len(), 100);
    let mut asked = 1;
    while let Some(more) = bench.model.history().more {
        assert!(!more.waiting);
        bench.user(UserAct::LoadMore(List::History));
        bench.wait(SECOND);
        asked += 1;
        assert_eq!(bench.count(is_history), asked);
    }
    let all: Vec<u64> = (501..=2_500).rev().collect();
    assert_eq!(runs(&bench), all);
    assert!(
        bench.model.history().note.is_some(),
        "it says that there is more"
    );

    // Read again, it goes as far as before, and shows nothing half read.
    bench.service.runs.push(run(2_501, 1));
    bench.held = true;
    bench.show(Page::History);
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
    bench.show(Page::History);
    let error = Response::Error(ErrorCode::Internal);
    bench.service.instead.push((is_history, error));
    bench.wait(3 * SECOND);
    bench.show(Page::History);
    let view = bench.model.history();
    assert_eq!(view.cards.len(), 3);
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
    bench.show(Page::History);
    for _ in 0..5 {
        bench.user(UserAct::LoadMore(List::History));
        bench.wait(5 * SECOND);
    }
    assert!(runs(&bench).len() <= 200);
    assert!(bench.count(is_history) <= 2);
    assert!(bench.model.history().more.is_none());
}

fn quarantine(path: &str) -> Action {
    Action::Quarantine {
        path: WinPath::new(path),
        sha256: Sha256([1; 32]),
    }
}

fn history(run: Run) -> (Bench, CardView) {
    let mut service = Service::new();
    let id = run.run;
    service.runs = vec![run];
    let mut bench = Bench::window(service);
    bench.show(Page::History);
    bench.open_on(Page::History, id, true);
    let card = bench.model.history().cards.remove(0);
    (bench, card)
}

fn undo(run: u64, steps: impl IntoIterator<Item = u32>) -> Option<Decision> {
    let steps = steps.into_iter().collect();
    Some(Decision::Undo { run, steps })
}

#[test]
fn a_run_says_how_each_step_ended_and_what_can_be_put_back() {
    let mut whole = run(1, 5);
    whole.steps[0].undone = true;
    whole.steps[1].outcome = None;
    whole.steps[1].can_undo = false;
    whole.steps[2].outcome = Some(Outcome::Failed(Failure::Other(-5)));
    whole.steps[2].can_undo = false;
    whole.steps[3].action = Action::RemoveAutostart(autostart("Demo"));
    whole.steps[4].action = quarantine(&format!(r"C:\{}\demo.exe", "a".repeat(5_000)));
    let (mut bench, card) = history(whole);
    assert_eq!(card.title, "Moved to quarantine “demo.exe”");
    assert_eq!(card.mark, Some(Mark::Tone(Tone::Attention)));
    assert_eq!(card.summary, "Only a part was undone: 1 of 3.");
    let told: Vec<String> = card
        .details
        .clone()
        .unwrap()
        .timeline
        .into_iter()
        .map(|one| one.text)
        .collect();
    let wanted = [
        "Removed the Defender exclusion “.exe”. Undone.",
        "Removing the Defender exclusion “.exe”. It is not known how it ended.",
        "The Defender exclusion “.exe” was not removed: Windows error -5.",
        "Removed the automatic start “Demo”.",
        "Moved to quarantine “demo.exe”.",
    ];
    assert_eq!(told, wanted);
    let text = details_text(&card);
    assert!(text.contains("characters left out") && text.chars().count() < 1_500);
    let page = Page::History;
    let all = "Undo";
    assert_eq!(bench.press(page, 1, all), undo(1, [3, 4]));
    assert_eq!(bench.press(page, 1, "Undo “demo.exe”"), undo(1, [4]));
    assert_eq!(bench.press(page, 1, "Undo “Demo”"), undo(1, [3]));
    // Closed, it has only the choice about the whole.
    bench.open_on(page, 1, false);
    let card = bench.model.history().cards.remove(0);
    assert_eq!(labels(&card), [all, "Details"]);
    assert!(card.details.is_none());
}

#[test]
fn how_a_run_went_is_told_in_a_few_words() {
    let done = Some(Outcome::Done);
    let failed = Some(Outcome::Failed(Failure::Managed));
    for (outcomes, tone, summary) in [
        (vec![done, done], Tone::Good, "Done."),
        (vec![done, Some(Outcome::AlreadyGone)], Tone::Good, "Done."),
        (
            vec![Some(Outcome::AlreadyGone)],
            Tone::Good,
            "It was already gone: there was nothing to do.",
        ),
        (
            vec![done, failed],
            Tone::Attention,
            "Done only in part: 1 of 2. The details say what is missing.",
        ),
        (
            vec![failed, failed],
            Tone::Bad,
            "It did not work: it is managed by the organisation of this PC.",
        ),
        (
            vec![done, None],
            Tone::Attention,
            "It is not known how this ended: it is under way, or it was stopped halfway.",
        ),
    ] {
        let mut one = run(1, outcomes.len());
        for (step, outcome) in one.steps.iter_mut().zip(outcomes) {
            step.outcome = outcome;
        }
        let (_, card) = history(one);
        assert_eq!(
            (card.mark, &*card.summary),
            (Some(Mark::Tone(tone)), summary)
        );
    }
    let mut undone = run(1, 2);
    undone.steps.iter_mut().for_each(|step| step.undone = true);
    let (_, card) = history(undone);
    assert_eq!(card.mark, Some(Mark::Tone(Tone::Off)));
    assert_eq!(card.summary, "Everything was undone.");
}

#[test]
fn why_nothing_can_be_put_back_is_said() {
    let off = |change: fn(&mut Step)| {
        let mut one = run(1, 1);
        one.steps[0].can_undo = false;
        change(&mut one.steps[0]);
        let (mut bench, card) = history(one);
        assert_eq!(bench.press(Page::History, 1, "Undo"), None);
        button(&card, "Undo").off.clone().unwrap()
    };
    assert!(off(|step| step.undone = true).contains("already"));
    assert_eq!(
        off(|step| step.outcome = Some(Outcome::Failed(Failure::Refused))),
        "Nothing was changed."
    );
    let closed = off(|step| {
        step.action = Action::TerminateProcess(tripwarden_core::ProcessKey {
            pid: 5,
            started: Timestamp(START),
        });
    });
    assert!(closed.contains("cannot open again"));
    assert!(off(|_| ()).contains("cannot be undone"));
}

#[test]
fn a_long_run_is_put_back_in_lots_that_fit_in_one_decision() {
    let (mut bench, card) = history(run(2, 180));
    let text = details_text(&card);
    assert!(text.contains("130 more actions are not shown."));
    let first = "Undo the first 150";
    assert_eq!(labels(&card), [first, "Hide details"]);
    assert_eq!(bench.press(Page::History, 2, first), undo(2, 0..150));

    // Of a run with one thing to put back there is one button.
    let (_, card) = history(run(3, 1));
    assert_eq!(labels(&card), ["Undo", "Hide details"]);

    // Once those are back the others can be, also where they are not shown.
    let run = &mut bench.service.runs[0];
    run.steps[..179]
        .iter_mut()
        .for_each(|step| step.undone = true);
    bench.wait(5 * SECOND);
    bench.input(Input::DecisionOver);
    let last = bench.press(Page::History, 2, "Undo");
    assert_eq!(last, undo(2, [179]));
}

#[test]
fn cards_of_every_page_open_without_a_request_and_not_too_many() {
    let mut bench = Bench::window(with_runs(30));
    bench.show(Page::History);
    bench.wait(5 * SECOND);
    let sent = bench.sent.len();
    for run in 1..=30 {
        bench.open_on(Page::History, run, true);
    }
    // One that is not there is not remembered.
    bench.open_on(Page::History, 999, true);
    let open = |bench: &Bench| {
        let cards = bench.model.history().cards.into_iter();
        let open = cards.filter(|card| card.details.is_some());
        open.map(|card| card.id).collect::<Vec<u64>>()
    };
    let last: Vec<u64> = (11..=30).rev().collect();
    assert_eq!(open(&bench), last);
    assert_eq!(bench.sent.len(), sent);
    // They stay open when the list is read again, without those that are gone.
    bench.service.runs.retain(|run| run.run != 30);
    bench.input(Input::DecisionOver);
    assert_eq!(open(&bench), last[1..]);
    // Nor do these take the place of another.
    bench.open_on(Page::History, 10, true);
    assert_eq!(open(&bench).len(), 20);
    bench.open_on(Page::History, 10, false);
    // The button that opens does the same as the card.
    bench.press(Page::History, 29, "Hide details");
    assert_eq!(open(&bench), last[2..]);
}

#[test]
fn a_file_with_a_name_that_misleads_says_so_where_the_user_decides() {
    let mut service = Service::new();
    service
        .quarantine
        .push(item(5, r"C:\Demo\invoice.pdf      .exe"));
    let mut bench = Bench::window(service);
    bench.show(Page::Quarantine);
    let card = bench.model.quarantine().cards.remove(0);
    assert_eq!(card.title, "invoice.pdf[6 spaces].exe");
    assert!(card.summary.contains("“.exe”"), "{}", card.summary);
    // The rest is among the details.
    bench.open_on(Page::Quarantine, 5, true);
    let card = bench.model.quarantine().cards.remove(0);
    assert!(details_text(&card).contains("Size: 2.0 KB"));

    // However long, the path is whole.
    let long = format!(r"C:\{}\demo.exe", "a".repeat(20_000));
    bench.service.quarantine = vec![item(6, &long)];
    bench.wait(5 * SECOND);
    bench.show(Page::Quarantine);
    let card = bench.model.quarantine().cards.remove(0);
    assert_eq!(card.path, Some(long));
}

#[test]
fn what_is_ignored_says_what_which_and_for_which_reason() {
    let mut service = Service::new();
    let scopes = [
        IgnoreScope::Autostart(autostart("Demo")),
        IgnoreScope::Folder(WinPath::new(r"C:\Demo\Tools")),
    ];
    for (scope, item) in scopes.into_iter().zip(1..) {
        service.ignored.push(IgnoredItem {
            item,
            added: Timestamp(START),
            entry: IgnoreEntry {
                rule: RuleId::AutostartUnsigned,
                scope,
            },
        });
    }
    let mut bench = Bench::window(service);
    bench.show(Page::Ignored);
    bench.open_on(Page::Ignored, 1, true);
    let cards = bench.model.ignored().cards;
    assert_eq!(cards[0].title, "The folder “Tools”");
    assert_eq!(cards[0].path.as_deref(), Some(r"C:\Demo\Tools"));
    assert_eq!(cards[1].title, "The automatic start “Demo”");
    let rule = "It is about: An unsigned program starts by itself.";
    assert!(cards[1].summary.ends_with(rule), "{}", cards[1].summary);
    assert!(details_text(&cards[1]).contains("demo.exe"));
    let unignore = bench.press(Page::Ignored, 1, "Stop ignoring");
    assert_eq!(unignore, Some(Decision::Unignore { item: 1 }));
}

#[test]
fn another_language_has_the_rows_read_again() {
    let mut bench = Bench::window(with_runs(1));
    bench.show(Page::History);
    bench.wait(5 * SECOND);
    bench.held = true;
    bench.input(Input::Reader(context(Language::Italian)));
    let text = |bench: &Bench| bench.model.history().cards[0].title.clone();
    assert!(text(&bench).starts_with("Removed the Defender"));
    bench.answer_held();
    assert!(text(&bench).starts_with("Tolta l'esclusione"));
    // Left meanwhile, it is read again when it is shown.
    bench.show(Page::Settings);
    bench.input(Input::Reader(context(Language::English)));
    bench.wait(5 * SECOND);
    bench.show(Page::History);
    assert!(text(&bench).starts_with("Removed the Defender"));
}

/// Each switch of the page: the setting, how it stands and why it is off.
fn switches(bench: &Bench) -> Vec<(Setting, bool, Option<String>)> {
    let rows = bench
        .model
        .settings()
        .groups
        .into_iter()
        .flat_map(|group| group.rows);
    let switches = rows.filter_map(|row| match row.control {
        SettingControl::Switch { setting, on } => Some((setting, on, row.off)),
        _ => None,
    });
    switches.collect()
}

#[test]
fn a_switch_asks_and_shows_what_the_service_says() {
    use tripwarden_protocol::Setting as Change;
    let switch = |setting, on| UserAct::Switch { setting, on };
    let mut bench = Bench::window(Service::new());
    bench.drop(Lost::Stopped);
    // They stay as they were, and nothing can be asked.
    let away = switches(&bench);
    assert_eq!(away.iter().filter(|(_, on, _)| *on).count(), 2);
    assert!(away.iter().all(|(_, _, off)| off.is_some()) && away.len() == 4);
    bench.user(switch(Setting::ObserveOnly, true));
    assert_eq!(bench.decided, []);

    bench.wait(5 * SECOND);
    let wanted = [
        (Setting::ObserveOnly, false, None),
        (Setting::HashLists, true, None),
        (Setting::YaraRules, true, None),
        (Setting::ScriptLogging, false, None),
    ];
    assert_eq!(switches(&bench), wanted);
    bench.user(switch(Setting::ObserveOnly, true));
    bench.user(switch(Setting::HashLists, false));
    bench.user(switch(Setting::YaraRules, false));
    bench.user(switch(Setting::ScriptLogging, true));
    let decided = [
        Change::ObserveOnly(true),
        Change::HashLists(false),
        Change::YaraRules(false),
        Change::FullScriptLogging(true),
    ];
    assert_eq!(bench.decided, decided.map(Decision::Set));
    // Nobody has confirmed yet.
    assert_eq!(switches(&bench), wanted);
    bench.service.settings.observe_only = true;
    bench.input(Input::News(News::Status(bench.service.status())));
    assert_eq!(switches(&bench)[0], (Setting::ObserveOnly, true, None));
    // It can be turned off: that is not an action.
    bench.user(switch(Setting::ObserveOnly, false));
    assert_eq!(bench.decided.len(), 5);
}

#[test]
fn the_settings_lead_to_what_is_ignored_and_tell_the_limits() {
    let bench = Bench::window(Service::new());
    let view = bench.model.settings();
    assert_eq!(
        (&*view.header.title, &*view.header.back),
        ("Settings", "Back")
    );
    let last = view.groups.last().unwrap().rows.last().unwrap();
    let link = SettingControl::Link {
        page: Page::Ignored,
        label: "Show".into(),
    };
    assert_eq!(last.control, link);
    assert_eq!(view.notes[0].paragraphs.len(), 3);
    let version = env!("CARGO_PKG_VERSION");
    assert!(view.notes[1].paragraphs[0].contains(version));
    let PageView::Ignored(header, _) = bench.model.screen(Page::Ignored).page else {
        panic!();
    };
    assert_eq!(header.title, last.title);
}

#[test]
fn around_every_page_there_is_what_waits_for_the_user() {
    let mut service = Service::new();
    let high = service.add(Level::High, START);
    service.add(Level::Review, START);
    service.add(Level::Info, START);
    let mut bench = Bench::window(service);
    for page in PAGES {
        let screen = bench.model.screen(page);
        assert_eq!(screen.page.page(), page);
        let line = "1 high risk · 1 worth checking · 1 for information · no event lost";
        assert_eq!(screen.footer, line);
        let badges: Vec<_> = screen
            .tabs
            .into_iter()
            .map(|tab| (tab.page, tab.badge))
            .collect();
        let badge = BadgeView {
            count: "2".into(),
            level: Level::High,
        };
        let wanted = [
            (Page::Findings, Some(badge)),
            (Page::History, None),
            (Page::Quarantine, None),
        ];
        assert_eq!(badges, wanted);
    }
    let news = bench.service.close(high, State::Resolved);
    bench.service.lost_events = 1_200;
    bench.news(news);
    let badge = bench.model.screen(Page::Findings).tabs[0].badge.clone();
    assert_eq!(badge.unwrap().level, Level::Review);
    let footer = |bench: &Bench| bench.model.screen(Page::History).footer;
    assert_eq!(
        footer(&bench),
        "1 worth checking · 1 for information · 1200 events lost"
    );
    bench.drop(Lost::Stopped);
    assert_eq!(footer(&bench), "Not connected to the service");
    assert!(bench.model.screen(Page::History).tabs[0].badge.is_none());
    let empty = Bench::window(Service::new());
    let line = "Nothing to look at · 0 for information · no event lost";
    assert_eq!(footer(&empty), line);
}

/// Tripwarden does not do what is not safe; only Defender is somebody else who says no.
#[test]
fn who_refused_is_said() {
    let refused = Some(Outcome::Failed(Failure::Refused));
    for (action, why) in [
        (
            Action::RemoveAutostart(autostart("Demo")),
            "it was not safe to do.",
        ),
        (quarantine(r"C:\Demo\demo.exe"), "it was not safe to do."),
        (
            remove_exclusion(".exe"),
            "Microsoft Defender did not accept it",
        ),
        (
            Action::EnableDefender,
            "Microsoft Defender did not accept it",
        ),
    ] {
        let mut one = run(1, 1);
        one.steps[0].action = action.clone();
        one.steps[0].outcome = refused;
        let answer = Ok(Response::Ran(one.clone()));
        let (_, card) = history(one);
        assert!(card.summary.contains(why), "{}", card.summary);
        assert!(details_text(&card).contains(why));
        // The program that asked says the same.
        let act = Decision::Act {
            finding: 7,
            revision: 1,
            actions: vec![0],
        };
        let told = crate::outcome(&act, &answer, Language::English);
        assert!(told.steps[0].ended.contains(why), "{}", told.steps[0].ended);
    }
}

#[test]
fn what_was_already_gone_is_not_said_to_have_been_done() {
    let mut one = run(1, 1);
    one.steps[0].action = quarantine(r"C:\Demo\demo.exe");
    one.steps[0].outcome = Some(Outcome::AlreadyGone);
    let (_, card) = history(one);
    assert_eq!(card.title, "Moving “demo.exe” to quarantine");
    assert_eq!(
        card.summary,
        "It was already gone: there was nothing to do."
    );
}
