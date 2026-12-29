use tripwarden_core::{Level, Subject};
use tripwarden_protocol::{ErrorCode, IgnoreTarget, Part, Request, State};

use super::service::{Service, exclusion, finding, remove_exclusion, unsigned};
use super::*;

fn is_detail(request: &Request) -> bool {
    matches!(request, Request::Finding { .. })
}

/// One high risk, open as a card.
fn one() -> (Bench, u64) {
    let mut service = Service::new();
    let id = service.add(Level::High, START);
    (Bench::window(service), id)
}

fn texts(buttons: &[Button]) -> Vec<&str> {
    buttons.iter().map(|button| &*button.text).collect()
}

fn decision(button: &Button) -> Decision {
    match &button.press {
        Ok(UserAct::Decide(decision)) => decision.clone(),
        other => panic!("{other:?}"),
    }
}

fn why_off(button: &Button) -> &str {
    button.press.as_ref().unwrap_err()
}

#[test]
fn a_closed_card_speaks_from_its_rules_and_an_open_one_from_its_details() {
    let mut service = Service::new();
    let id = service.add(Level::Review, START);
    let mut bench = Bench::window(service);
    let card = bench.card(id);
    assert_eq!(card.title, "Defender was weakened");
    assert_eq!(card.level_word, "Worth checking");
    assert_eq!(card.when, "today, 19:00");
    let from_rules = "Microsoft Defender is off, or was told to skip a large part of the PC.";
    assert_eq!(card.summary, from_rules);
    assert_eq!(texts(&card.buttons), ["Details"]);
    assert_eq!(bench.count(is_detail), 0, "nobody asked for the details");

    bench.held = true;
    bench.user(card.buttons[0].press.clone().unwrap());
    let details = bench.card(id).details.unwrap();
    assert_eq!(details.note.as_deref(), Some("Reading the details…"));
    bench.answer_held();
    let card = bench.card(id);
    let told = "Defender was told to ignore all “.exe” files.";
    assert_eq!(card.summary, told);
    let wanted = [
        "Have Defender check it again",
        "Close details",
        "Dismiss",
        "Ignore",
    ];
    assert_eq!(texts(&card.buttons), wanted);
    let details = card.details.unwrap();
    assert_eq!(details.timeline[0].text, told);
    assert_eq!((details.note, details.again), (None, None));
    assert_eq!(details.actions.len(), 1);
    assert!(!details.technical.is_empty());

    bench.user(UserAct::CloseCard(id));
    assert_eq!(bench.card(id).summary, from_rules);
}

#[test]
fn a_finding_that_changes_while_it_is_open_is_read_again_once() {
    let (mut bench, id) = one();
    let before = bench.count(is_detail);
    bench.held = true;
    let mut news = Vec::new();
    for value in [".dll", ".scr", ".bat"] {
        news.push(bench.service.change(id, |view| {
            view.finding.clues.push(exclusion(value, START));
            view.finding.actions.push(remove_exclusion(value));
        }));
    }
    bench.input(Input::News(news.remove(0)));
    assert_eq!(bench.count(is_detail), before + 1);
    // What is shown stays until the answer, and the others wait for it.
    let card = bench.card(id);
    assert_eq!(card.details.unwrap().actions.len(), 1);
    for news in news {
        bench.input(Input::News(news));
    }
    assert_eq!(bench.count(is_detail), before + 1);
    bench.answer_held();
    let card = bench.card(id);
    assert_eq!(card.details.unwrap().actions.len(), 4);
    assert_eq!(bench.count(is_detail), before + 1, "the answer had it all");
    // The decision is about what is seen now.
    assert_eq!(
        decision(button(&card.buttons, "Do all 4")),
        Decision::Act {
            finding: id,
            revision: 4,
            actions: vec![0, 1, 2, 3],
        }
    );
}

#[test]
fn a_change_that_comes_after_the_answer_was_written_is_asked_for_again() {
    let (mut bench, id) = one();
    let before = bench.count(is_detail);
    bench.held = true;
    let first = bench.service.change(id, |_| ());
    bench.input(Input::News(first));
    let second = bench.service.change(id, |view| {
        view.finding.actions.push(remove_exclusion(".dll"));
    });
    bench.input(Input::News(second));
    bench.answer_held();
    assert_eq!(bench.count(is_detail), before + 2);
    assert_eq!(bench.card(id).details.unwrap().actions.len(), 2);
}

#[test]
fn a_button_keeps_the_version_that_was_read_until_there_is_another_to_see() {
    let (mut bench, id) = one();
    let old = button(&bench.card(id).buttons, "Dismiss").clone();
    bench.held = true;
    let news = bench.service.change(id, |_| ());
    bench.news(news);
    let card = bench.card(id);
    assert_eq!(card.revision, 2);
    assert_eq!(button(&card.buttons, "Dismiss"), &old);
    bench.user(old.press.clone().unwrap());
    // Pressed a moment after the new version came: who confirms says that it changed.
    bench.answer_held();
    bench.user(old.press.unwrap());
    let seen = Decision::Dismiss {
        finding: id,
        revision: 1,
    };
    assert_eq!(bench.decided, [seen.clone(), seen]);

    // Not once it is closed.
    let news = bench.service.close(id, State::Resolved);
    bench.news(news);
    let card = bench.card(id);
    assert_eq!(texts(&card.buttons), ["Close details"]);
    assert!(card.details.unwrap().actions.is_empty());
    bench.user(UserAct::Decide(Decision::Dismiss {
        finding: id,
        revision: 1,
    }));
    assert_eq!(bench.decided.len(), 2);
}

#[test]
fn the_answer_about_a_card_closed_meanwhile_is_dropped() {
    let mut service = Service::new();
    let id = service.add(Level::Review, START);
    let mut bench = Bench::window(service);
    bench.held = true;
    bench.user(UserAct::OpenCard(id));
    bench.user(UserAct::CloseCard(id));
    let (before, redraws) = (screen(&bench.model), bench.redraws);
    bench.answer_held();
    assert_eq!(screen(&bench.model), before);
    assert_eq!(bench.redraws, redraws);
    // Closed before its turn: it is not even asked for.
    bench.held = true;
    let other = bench.service.add(Level::Review, START);
    bench.news(bench.service.news(other));
    bench.user(UserAct::OpenCard(id));
    bench.user(UserAct::OpenCard(other));
    bench.user(UserAct::CloseCard(other));
    bench.answer_held();
    assert_eq!(bench.details_read(), [id, id]);
}

#[test]
fn one_card_too_many_closes_the_one_opened_first() {
    let mut service = Service::new();
    let ids: Vec<u64> = (0..25).map(|_| service.add(Level::Review, START)).collect();
    let mut bench = Bench::window(service);
    for &id in &ids {
        bench.user(UserAct::OpenCard(id));
        bench.wait(SECOND);
    }
    let main = bench.model.findings().main;
    let mut open: Vec<u64> = main
        .iter()
        .filter(|card| card.details.is_some())
        .map(|card| card.id)
        .collect();
    open.sort_unstable();
    assert_eq!(open, ids[5..]);
}

#[test]
fn many_cards_opened_at_once_do_not_ask_too_much() {
    let mut service = Service::new();
    let ids: Vec<u64> = (0..20).map(|_| service.add(Level::Review, START)).collect();
    let mut bench = Bench::window(service);
    // The bench fails when there are more than ten requests in a second.
    for &id in &ids {
        bench.user(UserAct::OpenCard(id));
    }
    assert!(bench.count(is_detail) <= 10);
    bench.wait(3 * SECOND);
    assert_eq!(bench.count(is_detail), 20);
    let sent = bench.sent.len();
    bench.wait(60 * SECOND);
    assert_eq!(bench.sent.len(), sent);
}

#[test]
fn details_that_cannot_be_read_are_said_and_tried_again_only_if_the_user_wants() {
    for (code, note) in [
        (
            ErrorCode::TooLarge,
            "The details of this finding are too long to be shown.",
        ),
        (
            ErrorCode::NotFound,
            "Tripwarden no longer has the details of this finding.",
        ),
        (ErrorCode::Internal, "The details could not be read."),
    ] {
        let mut service = Service::new();
        let id = service.add(Level::High, START);
        let error = Response::Error(code);
        service.instead.push((is_detail, error));
        let mut bench = Bench::window(service);
        bench.wait(60 * SECOND);
        assert_eq!(bench.count(is_detail), 1, "{code:?}");
        let card = bench.card(id);
        let details = card.details.unwrap();
        assert_eq!(details.note.as_deref(), Some(note));
        assert_eq!(texts(&card.buttons), ["Close details"]);

        bench.service.instead.clear();
        bench.user(details.again.unwrap().press.unwrap());
        assert_eq!(bench.count(is_detail), 2);
        assert_eq!(bench.card(id).details.unwrap().note, None);
        // Opening what is open and read asks for nothing.
        bench.user(UserAct::OpenCard(id));
        assert_eq!(bench.count(is_detail), 2);
    }
}

#[test]
fn details_that_cannot_be_read_again_stay_and_say_that_they_are_old() {
    let (mut bench, id) = one();
    bench.held = true;
    let news = bench.service.change(id, |_| ());
    bench.news(news);
    bench.no_answers();
    let details = bench.card(id).details.unwrap();
    assert_eq!(details.actions.len(), 1);
    assert!(details.note.unwrap().contains("may be old"));
    assert!(details.again.is_some());
}

#[test]
fn a_service_with_too_much_to_do_is_asked_for_the_details_later() {
    let mut service = Service::new();
    let id = service.add(Level::High, START);
    let busy = Response::Error(ErrorCode::Busy);
    service.instead.push((is_detail, busy));
    let mut bench = Bench::with(Kind::Window, service);
    bench.input(Input::Woken);
    bench.wait(3 * SECOND);
    assert_eq!(bench.count(is_detail), 4);
    bench.service.instead.clear();
    bench.wait(SECOND);
    assert_eq!(bench.card(id).details.unwrap().note, None);
}

#[test]
fn why_a_decision_cannot_be_taken_is_said() {
    let (mut bench, id) = one();
    let act = "Have Defender check it again";
    bench.service.settings.observe_only = true;
    bench.input(Input::News(News::Status(bench.service.status())));
    let card = bench.card(id);
    assert!(why_off(button(&card.buttons, act)).contains("only watching"));
    let details = card.details.unwrap();
    assert!(why_off(&details.actions[0].button).contains("only watching"));
    // Nothing is touched by these.
    assert!(button(&card.buttons, "Ignore").press.is_ok());
    assert!(button(&card.buttons, "Dismiss").press.is_ok());
    // Nor does a press that comes late get through.
    let late = Decision::Act {
        finding: id,
        revision: 1,
        actions: vec![0],
    };
    bench.user(UserAct::Decide(late.clone()));
    assert_eq!(bench.decided, []);

    bench.service.settings.observe_only = false;
    bench.service.failed_parts = vec![Part::Store];
    bench.input(Input::News(News::Status(bench.service.status())));
    let buttons = bench.card(id).buttons;
    for text in [act, "Dismiss", "Ignore"] {
        assert!(why_off(button(&buttons, text)).contains("cannot save"));
    }
    bench.service.failed_parts.clear();
    bench.input(Input::News(News::Status(bench.service.status())));

    bench.input(Input::Decisions { possible: false });
    let buttons = bench.card(id).buttons;
    for text in [act, "Dismiss", "Ignore"] {
        assert!(why_off(button(&buttons, text)).contains("installed"));
    }
    bench.input(Input::Decisions { possible: true });
    bench.user(UserAct::Decide(late.clone()));
    assert_eq!(bench.decided, std::slice::from_ref(&late));

    bench.drop(Lost::Stopped);
    let buttons = bench.card(id).buttons;
    for text in [act, "Dismiss", "Ignore"] {
        assert!(why_off(button(&buttons, text)).contains("does not answer"));
    }
    bench.user(UserAct::Decide(late));
    assert_eq!(bench.decided.len(), 1);
}

#[test]
fn what_can_be_ignored_is_on_the_card_when_it_is_one_and_beside_each_when_there_are_more() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    // The same program twice: ignoring one ignores the other.
    unsigned(&mut new, 5, r"C:\Users\giulia\Downloads\demo.exe", START);
    unsigned(
        &mut new,
        6,
        r"C:\Users\giulia\Downloads\demo.exe",
        START + 1,
    );
    let id = service.add_finding(new.clone());
    let mut bench = Bench::window(service);
    let ignore = |clue, target| Decision::Ignore {
        finding: id,
        revision: bench.service.summary(id).revision,
        clue,
        target,
    };
    let card = bench.card(id);
    assert!(card.details.as_ref().unwrap().clues.is_empty());
    let item = decision(button(&card.buttons, "Ignore"));
    assert_eq!(item, ignore(0, IgnoreTarget::Item));
    let folder = decision(button(&card.buttons, "Ignore the whole folder"));
    assert_eq!(folder, ignore(0, IgnoreTarget::Folder));

    let news = bench.service.change(id, |view| {
        let mut defender = exclusion(".exe", START);
        view.finding.clues.insert(1, defender.clone());
        // Nothing can be ignored of this one.
        defender.subject = Subject::Defender;
        view.finding.clues.insert(0, defender);
    });
    bench.news(news);
    let card = bench.card(id);
    assert!(card.buttons.iter().all(|one| !one.text.contains("Ignore")));
    let clues = card.details.unwrap().clues;
    assert_eq!(clues.len(), 2);
    assert!(clues[0].text.contains("demo.exe"), "{}", clues[0].text);
    assert_eq!(
        texts(&clues[0].buttons),
        ["Ignore", "Ignore the whole folder"]
    );
    assert_eq!(texts(&clues[1].buttons), ["Ignore"]);
    assert!(clues[1].text.contains(".exe"));
    let positions = clues.iter().map(|clue| match decision(&clue.buttons[0]) {
        Decision::Ignore { clue, .. } => clue,
        other => panic!("{other:?}"),
    });
    assert_eq!(positions.collect::<Vec<u32>>(), [1, 2]);
}

#[test]
fn a_finding_with_a_great_many_actions_shows_the_first_and_says_so() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    for number in 0..200 {
        let value = format!(".x{number}");
        new.clues.push(exclusion(&value, START));
        new.actions.push(remove_exclusion(&value));
    }
    let id = service.add_finding(new);
    let bench = Bench::window(service);
    let card = bench.card(id);
    let Decision::Act { actions, .. } = decision(button(&card.buttons, "Do the first 150")) else {
        panic!();
    };
    assert_eq!(actions, (0..150).collect::<Vec<u32>>());
    let details = card.details.unwrap();
    assert_eq!((details.actions.len(), details.clues.len()), (150, 30));
    let left = details.actions_left_out.as_deref();
    assert_eq!(left, Some("50 more actions are not shown."));
    let left = details.clues_left_out.as_deref();
    assert_eq!(left, Some("170 more clues are not shown."));
    let one = &details.actions[1];
    let alone = Decision::Act {
        finding: id,
        revision: 1,
        actions: vec![1],
    };
    assert_eq!(decision(&one.button), alone);
}

#[test]
fn a_finding_that_a_notification_names_is_shown_wherever_it_is() {
    let mut service = Service::new();
    let old = service.add(Level::Info, START);
    let closed = service.add(Level::High, START);
    for number in 0..700 {
        service.add(Level::Info, START + number);
    }
    service.close(closed, State::Ignored);
    let gone = 9_999;
    let mut bench = Bench::with(Kind::Window, service);
    bench.user(UserAct::OpenCard(old));
    bench.input(Input::Woken);
    bench.wait(5 * SECOND);
    let card = bench.card(old);
    assert!(card.details.is_some_and(|details| details.note.is_none()));
    bench.user(UserAct::OpenCard(closed));
    bench.wait(SECOND);
    assert_eq!(bench.card(closed).state, State::Ignored);

    bench.user(UserAct::OpenCard(gone));
    let note = bench.model.findings().note;
    let missing = "The finding you asked for is not there any more.";
    assert_eq!(note.as_deref(), Some(missing));
    bench.user(UserAct::CloseCard(gone));
    assert_ne!(bench.model.findings().note.as_deref(), Some(missing));
}

#[test]
fn another_reader_has_the_open_cards_read_again() {
    let (mut bench, id) = one();
    let read = bench.count(is_detail);
    bench.held = true;
    bench.input(Input::Reader(context(Language::Italian)));
    let card = bench.card(id);
    assert_eq!(card.level_word, "Rischio alto");
    let old = card.details.unwrap().timeline;
    assert!(old[0].text.starts_with("Defender was"), "the old ones stay");
    bench.answer_held();
    let new = bench.card(id).details.unwrap().timeline;
    assert!(new[0].text.starts_with("Defender è"));
    assert_eq!(bench.count(is_detail), read + 1);
    // The same reader again changes nothing.
    let sent = bench.sent.len();
    bench.input(Input::Reader(context(Language::Italian)));
    assert_eq!(bench.sent.len(), sent);
}

#[test]
fn today_becomes_yesterday_at_midnight() {
    let (mut bench, id) = one();
    assert_eq!(bench.card(id).when, "today, 19:00");
    let redraws = bench.redraws;
    bench.wait(5 * 3_600 * SECOND - 21 * SECOND);
    assert_eq!((bench.redraws, bench.woken), (redraws, 0));
    bench.wait(2 * SECOND);
    assert_eq!(bench.card(id).when, "yesterday, 19:00");
    assert_eq!((bench.redraws, bench.woken), (redraws + 1, 1));
}
