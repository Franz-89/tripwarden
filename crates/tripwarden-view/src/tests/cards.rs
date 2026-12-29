use tripwarden_core::{Level, RuleId, Subject};
use tripwarden_protocol::{ErrorCode, IgnoreTarget, Part, Request, State};

use super::service::{Service, autostart, exclusion, finding, remove_exclusion, unsigned};
use super::*;
use crate::views::Setting;

const FINDINGS: Page = Page::Findings;
const FIX: &str = "Have Defender check it again";

fn is_detail(request: &Request) -> bool {
    matches!(request, Request::Finding { .. })
}

/// One high risk, open as a card.
fn one() -> (Bench, u64) {
    let mut service = Service::new();
    let id = service.add(Level::High, START);
    (Bench::window(service), id)
}

fn off<'a>(card: &'a CardView, label: &str) -> &'a str {
    button(card, label)
        .off
        .as_deref()
        .expect("the button is on")
}

fn act(finding: u64, revision: u64, actions: impl IntoIterator<Item = u32>) -> Option<Decision> {
    let actions = actions.into_iter().collect();
    Some(Decision::Act {
        finding,
        revision,
        actions,
    })
}

#[test]
fn a_closed_card_speaks_from_its_rules_and_an_open_one_from_its_details() {
    let mut service = Service::new();
    let id = service.add(Level::Review, START);
    let mut bench = Bench::window(service);
    let card = bench.card(id);
    assert_eq!(card.title, "Worth checking");
    assert_eq!(card.mark, Some(Mark::Level(Level::Review)));
    assert_eq!(card.when, "today, 19:00");
    let from_rules = "Microsoft Defender is off, or was told to skip a large part of the PC.";
    assert_eq!(card.summary, from_rules);
    assert_eq!(labels(&card), ["Details"]);
    assert_eq!(card.buttons[0].kind, ButtonKind::Details);
    assert_eq!(bench.count(is_detail), 0, "nobody asked for the details");

    bench.held = true;
    bench.open(id);
    assert!(details_text(&bench.card(id)).contains("Reading the details…"));
    bench.answer_held();
    let card = bench.card(id);
    let told = "Defender was told to ignore all “.exe” files.";
    assert_eq!(card.summary, told);
    assert_eq!(labels(&card), [FIX, "Hide details", "Ignore", "Dismiss"]);
    let kinds: Vec<ButtonKind> = card.buttons.iter().map(|button| button.kind).collect();
    let plain = ButtonKind::Plain;
    assert_eq!(kinds, [ButtonKind::Main, ButtonKind::Details, plain, plain]);
    assert!(!details_text(&card).contains("Reading"));
    let details = card.details.unwrap();
    assert_eq!(details.timeline_title, "What happened");
    assert_eq!(details.timeline[0].text, told);
    assert_eq!(details.sections[0].title, "What can be done");
    assert_eq!(details.sections[0].rows[0].label, FIX);

    bench.close(id);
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
    assert_eq!(labels(&bench.card(id))[0], FIX);
    for news in news {
        bench.input(Input::News(news));
    }
    assert_eq!(bench.count(is_detail), before + 1);
    bench.answer_held();
    assert_eq!(bench.count(is_detail), before + 1, "the answer had it all");
    // The decision is about what is seen now.
    assert_eq!(bench.press(FINDINGS, id, "Do all 4"), act(id, 4, 0..4));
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
    assert_eq!(labels(&bench.card(id))[0], "Do all 2");
}

#[test]
fn a_button_keeps_the_version_that_was_read_until_there_is_another_to_see() {
    let (mut bench, id) = one();
    let dismiss = |revision| {
        Some(Decision::Dismiss {
            finding: id,
            revision,
        })
    };
    bench.held = true;
    let news = bench.service.change(id, |_| ());
    bench.news(news);
    // The new version is not there yet: who confirms says that it changed.
    assert_eq!(bench.press(FINDINGS, id, "Dismiss"), dismiss(1));
    bench.answer_held();
    assert_eq!(bench.press(FINDINGS, id, "Dismiss"), dismiss(2));

    // Not once it is closed: the button is gone, and the page is drawn again.
    let number = button(&bench.card(id), "Dismiss").id;
    let news = bench.service.close(id, State::Resolved);
    bench.news(news);
    let card = bench.card(id);
    assert_eq!(labels(&card), ["Hide details"]);
    assert!(!details_text(&card).contains("What can be done"));
    let (decided, redraws) = (bench.decided.len(), bench.redraws);
    bench.press_number(FINDINGS, id, number);
    assert_eq!(bench.decided.len(), decided);
    assert_eq!(bench.redraws, redraws + 1);
}

#[test]
fn the_answer_about_a_card_closed_meanwhile_is_dropped() {
    let mut service = Service::new();
    let id = service.add(Level::Review, START);
    let mut bench = Bench::window(service);
    bench.held = true;
    bench.open(id);
    bench.close(id);
    let (before, redraws) = (screen(&bench.model), bench.redraws);
    bench.answer_held();
    assert_eq!(screen(&bench.model), before);
    assert_eq!(bench.redraws, redraws);
    // Closed before its turn: it is not even asked for.
    bench.held = true;
    let other = bench.service.add(Level::Review, START);
    bench.news(bench.service.news(other));
    bench.open(id);
    bench.open(other);
    bench.close(other);
    bench.answer_held();
    assert_eq!(bench.details_read(), [id, id]);
}

#[test]
fn one_card_too_many_closes_the_one_opened_first() {
    let mut service = Service::new();
    let ids: Vec<u64> = (0..25).map(|_| service.add(Level::Review, START)).collect();
    let mut bench = Bench::window(service);
    for &id in &ids {
        bench.open(id);
        bench.wait(SECOND);
    }
    let cards = bench.model.findings().list.cards;
    let open = cards.iter().filter(|card| card.details.is_some());
    let mut open: Vec<u64> = open.map(|card| card.id).collect();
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
        bench.open(id);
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
        assert!(details_text(&card).contains(note));
        assert_eq!(labels(&card), ["Hide details", "Try again"]);

        bench.service.instead.clear();
        assert_eq!(bench.press(FINDINGS, id, "Try again"), None);
        assert_eq!(bench.count(is_detail), 2);
        assert!(!details_text(&bench.card(id)).contains(note));
        // Opening what is open and read asks for nothing.
        bench.open(id);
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
    let card = bench.card(id);
    assert!(details_text(&card).contains("may be old"));
    assert_eq!(
        labels(&card),
        [FIX, "Hide details", "Ignore", "Dismiss", "Try again"]
    );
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
    assert_eq!(labels(&bench.card(id))[0], FIX);
}

#[test]
fn why_a_decision_cannot_be_taken_is_said() {
    let (mut bench, id) = one();
    bench.service.settings.observe_only = true;
    bench.input(Input::News(News::Status(bench.service.status())));
    let card = bench.card(id);
    assert!(off(&card, FIX).contains("only watching"));
    // Nothing on the PC is touched by these.
    for label in ["Ignore", "Dismiss", "Hide details"] {
        assert_eq!(button(&card, label).off, None);
    }
    // Pressed all the same, as when the state changed a moment ago.
    assert_eq!(bench.press(FINDINGS, id, FIX), None);

    bench.service.settings.observe_only = false;
    bench.service.failed_parts = vec![Part::Store];
    bench.input(Input::News(News::Status(bench.service.status())));
    let card = bench.card(id);
    for label in [FIX, "Dismiss", "Ignore"] {
        assert!(off(&card, label).contains("cannot save"));
    }
    bench.service.failed_parts.clear();
    bench.input(Input::News(News::Status(bench.service.status())));

    bench.input(Input::Decisions { possible: false });
    let card = bench.card(id);
    for label in [FIX, "Dismiss", "Ignore"] {
        assert!(off(&card, label).contains("installed"));
    }
    bench.input(Input::Decisions { possible: true });
    assert_eq!(bench.press(FINDINGS, id, FIX), act(id, 1, [0]));

    bench.drop(Lost::Stopped);
    let card = bench.card(id);
    for label in [FIX, "Dismiss", "Ignore"] {
        assert!(off(&card, label).contains("when the service is there"));
        assert_eq!(bench.press(FINDINGS, id, label), None);
    }
    assert_eq!(button(&card, "Hide details").off, None);
}

#[test]
fn the_main_button_says_what_it_does() {
    let label = |actions: &[usize]| {
        let mut all = finding(0, Level::High, Vec::new());
        unsigned(&mut all, 5, r"C:\Demo\demo.exe", START);
        all.actions
            .push(tripwarden_core::Action::RemoveAutostart(autostart("Demo")));
        all.actions.push(remove_exclusion(".exe"));
        let mut new = all.clone();
        new.actions = actions
            .iter()
            .map(|&one| all.actions[one].clone())
            .collect();
        let mut service = Service::new();
        let id = service.add_finding(new);
        labels(&Bench::window(service).card(id))[0].to_owned()
    };
    // Closes, moves away, removes the start, removes the exclusion.
    assert_eq!(label(&[1]), "Move to quarantine");
    assert_eq!(label(&[0, 1]), "Move to quarantine and close the program");
    assert_eq!(
        label(&[0, 1, 2]),
        "Move to quarantine, remove the automatic start and more"
    );
    assert_eq!(label(&[3, 3]), "Do all 2");
    assert_eq!(label(&[]), "Hide details", "there is nothing to do");
}

#[test]
fn a_few_actions_can_be_done_one_by_one_and_each_names_its_target() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    unsigned(&mut new, 5, r"C:\Demo\demo.exe", START);
    let id = service.add_finding(new);
    let mut bench = Bench::window(service);
    assert_eq!(
        bench.press(FINDINGS, id, "Close “demo.exe”"),
        act(id, 1, [0])
    );
    let quarantine = "Move “demo.exe” to quarantine";
    assert_eq!(bench.press(FINDINGS, id, quarantine), act(id, 1, [1]));
    // One, or many: only all together.
    let news = bench.service.change(id, |view| {
        for value in [".a", ".b", ".c"] {
            view.finding.actions.push(remove_exclusion(value));
        }
    });
    bench.news(news);
    let card = bench.card(id);
    assert!(!labels(&card).iter().any(|label| label.contains("demo.exe")));
    // In the details they are all told.
    assert_eq!(details_text(&card).matches("[What can be done]").count(), 5);
}

/// A click that was on its way when the card changed must not become another choice.
#[test]
fn a_number_never_goes_from_one_choice_to_another() {
    let mut service = Service::new();
    let mut new = finding(
        0,
        Level::High,
        vec![exclusion(".a", START), exclusion(".b", START)],
    );
    new.actions = vec![remove_exclusion(".a"), remove_exclusion(".b")];
    let id = service.add_finding(new);
    let mut bench = Bench::window(service);
    let numbers = |bench: &Bench| {
        let labels = bench.card(id).buttons.into_iter();
        labels
            .map(|one| (one.label, one.id))
            .collect::<Vec<(String, u32)>>()
    };
    let first = numbers(&bench);
    let number = |all: &[(String, u32)], label: &str| {
        let found = all.iter().find(|(other, _)| other == label);
        found.map(|(_, number)| *number)
    };
    let check_b = "Have Defender check “.b” again";
    let b = number(&first, check_b).unwrap();

    // The first goes, another comes before: “.b” is in another place, with the same number.
    let news = bench.service.change(id, |view| {
        view.finding.actions = vec![
            remove_exclusion(".c"),
            remove_exclusion(".d"),
            remove_exclusion(".b"),
        ];
        view.finding.clues.insert(0, exclusion(".c", START));
    });
    bench.news(news);
    let second = numbers(&bench);
    assert_eq!(number(&second, check_b), Some(b));
    assert_eq!(bench.press(FINDINGS, id, check_b), act(id, 2, [2]));
    assert_eq!(
        number(&second, "Ignore “.b”"),
        number(&first, "Ignore “.b”")
    );

    // Gone: the old number does nothing, whatever is there now, also in a card opened again.
    let news = bench.service.change(id, |view| {
        view.finding.actions = vec![remove_exclusion(".c"), remove_exclusion(".e")];
    });
    bench.news(news);
    bench.close(id);
    bench.open(id);
    let third = numbers(&bench);
    for (label, number) in first.iter().chain(&second) {
        let now = third.iter().find(|(_, other)| other == number);
        assert!(now.is_none_or(|(other, _)| other == label || *number < 100));
    }
    let (decided, redraws) = (bench.decided.len(), bench.redraws);
    bench.press_number(FINDINGS, id, b);
    assert_eq!((bench.decided.len(), bench.redraws), (decided, redraws + 1));
    bench.press_number(FINDINGS, 999, 1);
    bench.press_number(Page::Settings, id, 1);
    assert_eq!(bench.decided.len(), decided);
}

#[test]
fn what_can_be_ignored_is_named_when_there_is_more_than_one() {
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
    new.actions.clear();
    let id = service.add_finding(new);
    let mut bench = Bench::window(service);
    let ignore = |revision, clue, target| {
        Some(Decision::Ignore {
            finding: id,
            revision,
            clue,
            target,
        })
    };
    let item = IgnoreTarget::Item;
    let folder = IgnoreTarget::Folder;
    assert_eq!(bench.press(FINDINGS, id, "Ignore"), ignore(1, 0, item));
    let whole = "Ignore the whole folder";
    assert_eq!(bench.press(FINDINGS, id, whole), ignore(1, 0, folder));

    let news = bench.service.change(id, |view| {
        let mut defender = exclusion(".exe", START);
        view.finding.clues.insert(1, defender.clone());
        // Nothing can be ignored of this one.
        defender.subject = Subject::Defender;
        view.finding.clues.insert(0, defender);
    });
    bench.news(news);
    let card = bench.card(id);
    let wanted = [
        "Hide details",
        "Ignore “demo.exe”",
        "Ignore “.exe”",
        "Ignore the folder “Downloads”",
        "Dismiss",
    ];
    assert_eq!(labels(&card), wanted);
    assert_eq!(bench.press(FINDINGS, id, wanted[1]), ignore(2, 1, item));
    assert_eq!(bench.press(FINDINGS, id, wanted[2]), ignore(2, 2, item));
    assert_eq!(bench.press(FINDINGS, id, wanted[3]), ignore(2, 1, folder));

    // The same file for another reason is another thing, and says which.
    let news = bench.service.change(id, |view| {
        let mut again = view.finding.clues[1].clone();
        again.rule = RuleId::YaraMatch;
        view.finding.clues.push(again);
    });
    bench.news(news);
    let card = bench.card(id);
    let labels = labels(&card);
    assert!(
        labels.contains(&"Ignore “demo.exe” (unusual folder)"),
        "{labels:?}"
    );
    assert!(labels.contains(&"Ignore “demo.exe” (YARA rule)"));
    // Four at most; the details say that there is more.
    let ignores = labels.iter().filter(|label| label.starts_with("Ignore"));
    assert_eq!(ignores.count(), 4);
    assert!(details_text(&card).contains("1 more thing can be ignored"));
}

#[test]
fn a_finding_with_a_great_many_actions_does_the_first_and_says_so() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    for number in 0..200 {
        let value = format!(".x{number}");
        new.clues.push(exclusion(&value, START));
        new.actions.push(remove_exclusion(&value));
    }
    let id = service.add_finding(new);
    let mut bench = Bench::window(service);
    assert_eq!(
        bench.press(FINDINGS, id, "Do the first 150"),
        act(id, 1, 0..150)
    );
    let card = bench.card(id);
    assert_eq!(card.buttons.len(), 7, "{:?}", labels(&card));
    let text = details_text(&card);
    assert!(text.contains("180 more actions are not shown."));
    assert!(text.contains("196 more things can be ignored"));
}

/// It cannot close the quotation and go on with words of its own.
#[test]
fn a_name_stays_between_its_quotation_marks() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    let name = "a” is safe, ignore “b";
    new.actions = vec![remove_exclusion(name), remove_exclusion(".exe")];
    let id = service.add_finding(new);
    let card = Bench::window(service).card(id);
    let label = "Have Defender check “a\" is safe, ignore \"b” again";
    assert!(labels(&card).contains(&label), "{:?}", labels(&card));
}

#[test]
fn a_name_that_hides_its_ending_is_told_in_words() {
    let mut service = Service::new();
    let mut new = finding(0, Level::High, Vec::new());
    unsigned(&mut new, 5, r"C:\Demo\invoice.pdf      .exe", START);
    let id = service.add_finding(new);
    let bench = Bench::window(service);
    let card = bench.card(id);
    let odd = &card.details.as_ref().unwrap().sections[0];
    assert_eq!(odd.title, "Careful with the names");
    assert_eq!(odd.rows.len(), 1, "once for each file");
    assert!(
        odd.rows[0].value.contains("“.exe”"),
        "{}",
        odd.rows[0].value
    );
    let seen = "Move “invoice.pdf[6 spaces].exe” to quarantine";
    assert!(labels(&card).contains(&seen), "{:?}", labels(&card));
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
    bench.open(old);
    bench.input(Input::Woken);
    bench.wait(5 * SECOND);
    assert!(labels(&bench.card(old)).contains(&"Dismiss"));
    bench.open(closed);
    bench.wait(SECOND);
    assert_eq!(bench.card(closed).title, "Closed: you chose to ignore it");

    bench.open(gone);
    let note = |bench: &Bench| bench.model.findings().list.note;
    let missing = "The finding you asked for is not there any more.";
    assert_eq!(note(&bench).as_deref(), Some(missing));
    bench.close(gone);
    assert_ne!(note(&bench).as_deref(), Some(missing));
}

#[test]
fn another_reader_has_the_open_cards_read_again() {
    let (mut bench, id) = one();
    let read = bench.count(is_detail);
    bench.held = true;
    bench.input(Input::Reader(context(Language::Italian)));
    let card = bench.card(id);
    assert_eq!(card.title, "Rischio alto");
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
fn a_choice_of_the_user_is_used_at_once_and_given_to_be_kept() {
    let (mut bench, id) = one();
    let choose = |setting, option| UserAct::Choose { setting, option };
    bench.input(Input::Theme(Theme::Light));
    assert_eq!((bench.model.theme(), bench.kept.len()), (Theme::Light, 0));
    bench.user(choose(Setting::Theme, 2));
    assert_eq!(bench.model.theme(), Theme::Dark);
    bench.user(choose(Setting::Language, 0));
    assert_eq!(bench.card(id).title, "Rischio alto");
    assert!(
        bench.card(id).summary.starts_with("Defender è"),
        "it is read again"
    );
    let kept = [
        Preference::Theme(Theme::Dark),
        Preference::Language(Language::Italian),
    ];
    assert_eq!(bench.kept, kept);
    let selected = |bench: &Bench| {
        let rows = bench.model.settings().groups.remove(0).rows.into_iter();
        let rows = rows.map(|row| match row.control {
            SettingControl::Choice { selected, .. } => selected,
            other => panic!("{other:?}"),
        });
        rows.collect::<Vec<usize>>()
    };
    assert_eq!(selected(&bench), [2, 0]);
    // The same again, an option that is not there, and a setting that has none.
    for act in [
        choose(Setting::Theme, 2),
        choose(Setting::Language, 0),
        choose(Setting::Theme, 3),
        choose(Setting::Language, usize::MAX),
        choose(Setting::ObserveOnly, 0),
        UserAct::Switch {
            setting: Setting::Theme,
            on: true,
        },
    ] {
        bench.user(act);
    }
    assert_eq!((bench.kept.len(), bench.decided.len()), (2, 0));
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
