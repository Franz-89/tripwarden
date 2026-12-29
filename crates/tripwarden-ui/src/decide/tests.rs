//! A decision from its words to its outcome, without the window.
use super::*;
use crate::metrics::Dpi;
use crate::pretended::{
    Pretended,
    lists::{HIGH, LINKED, LONG, SCRIPTS},
};
use std::path::PathBuf;
use tripwarden_protocol::{Setting, State};
use tripwarden_view::Confirmation;

const LANGUAGE: Language = Language::English;

pub(super) fn task(pretended: &Pretended, decision: Decision) -> Task {
    let service = Service::pretended(&pretended.name, &pretended.owner);
    // As it arrives: in words.
    let decision = Decision::from_args(&decision.to_args()).unwrap();
    Task::read(service, decision, LANGUAGE)
}

pub(super) fn act(pretended: &Pretended, finding: u64, actions: &[u32]) -> Decision {
    Decision::Act {
        finding,
        revision: pretended.pc().revision_of(finding),
        actions: actions.to_vec(),
    }
}

pub(super) fn asked(task: &Task) -> Confirmation {
    match task.first_stage() {
        Stage::Asking(asked) => asked,
        stage => panic!("{stage:?}"),
    }
}

/// Everything that is shown about what will be done.
fn values(asked: &Confirmation) -> Vec<&str> {
    let lines = asked.items.iter().flat_map(|item| &item.lines);
    lines.map(|line| line.value.as_str()).collect()
}

/// What was asked that changes something.
pub(super) fn changes(pretended: &Pretended) -> usize {
    let pc = pretended.pc();
    let asked = pc.asked.iter();
    asked
        .filter(|request| request.needs_administrator())
        .count()
}

fn is_open(pretended: &Pretended, id: u64) -> bool {
    let answer = pretended.pc().reply(&Request::Finding { id });
    matches!(answer, Response::Finding(view) if view.state == State::Open)
}

#[test]
fn a_confirmed_decision_is_carried_out_as_it_was_shown() {
    let pretended = Pretended::start().unwrap();
    let task = task(&pretended, act(&pretended, LINKED, &[1]));
    let asked = asked(&task);
    assert_eq!((&asked.changed, &asked.refused), (&None, &None));
    assert!(asked.confirm.is_some());
    let real = r"D:\Archivio\Vecchio PC\Strumenti\setup.exe";
    assert!(values(&asked).iter().any(|value| value.contains(real)));
    assert_eq!(changes(&pretended), 0, "nothing before the user confirms");

    let request = task.request().unwrap();
    let outcome = task.carry_out(request.clone());
    assert_eq!(outcome.tone, Tone::Good, "{outcome:?}");
    assert_eq!(End::of(&outcome), End::Done);
    assert_eq!(pretended.pc().asked.last(), Some(&request));
    assert!(!is_open(&pretended, LINKED));
}

#[test]
fn a_decision_that_is_cancelled_asks_for_nothing() {
    let pretended = Pretended::start().unwrap();
    drop(task(&pretended, act(&pretended, HIGH, &[0, 1, 2])));
    assert_eq!(changes(&pretended), 0);
    assert!(is_open(&pretended, HIGH));
}

#[test]
fn what_changed_before_the_question_is_said_and_is_what_gets_confirmed() {
    let pretended = Pretended::start().unwrap();
    let old = act(&pretended, HIGH, &[0]);
    pretended.pc().touch(HIGH);
    let task = task(&pretended, old);
    assert!(asked(&task).changed.is_some());
    let outcome = task.carry_out(task.request().unwrap());
    assert_eq!(End::of(&outcome), End::Done);
}

#[test]
fn what_changes_during_the_question_is_not_carried_out() {
    let pretended = Pretended::start().unwrap();
    let task = task(&pretended, act(&pretended, HIGH, &[0]));
    pretended.pc().touch(HIGH);
    let outcome = task.carry_out(task.request().unwrap());
    assert_eq!(outcome.tone, Tone::Bad);
    assert_eq!(End::of(&outcome), End::Failed);
    assert!(is_open(&pretended, HIGH));
}

#[test]
fn what_cannot_be_done_is_not_even_asked() {
    let pretended = Pretended::start().unwrap();
    let missing = Decision::Delete { item: 99 };
    let on = Decision::Set(Setting::HashLists(true));
    pretended.pc().set(Setting::ObserveOnly(true));
    for decision in [missing, on, act(&pretended, HIGH, &[0])] {
        let task = task(&pretended, decision);
        let asked = asked(&task);
        assert!(asked.confirm.is_none() && asked.refused.is_some());
        assert_eq!(task.request(), None);
    }
}

#[test]
fn a_long_path_is_shown_whole() {
    let pretended = Pretended::start().unwrap();
    let asked = asked(&task(&pretended, act(&pretended, LONG, &[1])));
    assert!(values(&asked).iter().any(|value| value.len() >= 400));
}

#[test]
fn a_service_that_goes_away_leaves_the_outcome_unknown() {
    let mut pretended = Pretended::start().unwrap();
    let task = task(&pretended, act(&pretended, HIGH, &[0]));
    pretended.go_away();
    let outcome = task.carry_out(task.request().unwrap());
    assert_eq!(outcome.tone, Tone::Attention);
    assert_eq!(End::of(&outcome), End::Failed);

    let decision = Decision::Restore { item: 1 };
    let task = Task::read(task.service, decision, LANGUAGE);
    assert_eq!(task.request(), None);
    assert!(matches!(task.first_stage(), Stage::Over(over) if over.tone == Tone::Bad));
}

#[test]
fn a_pipe_of_somebody_else_is_not_asked_anything() {
    let pretended = Pretended::start().unwrap();
    // The program itself accepts only the system and the administrators.
    let service = Service::pretended(&pretended.name, "S-1-5-18");
    let task = Task::read(service, Decision::Restore { item: 1 }, LANGUAGE);
    assert!(matches!(task.first_stage(), Stage::Over(_)));
    assert!(pretended.pc().asked.is_empty());
}

#[test]
fn a_question_is_drawn_with_files_of_windows_alone() {
    let pretended = Pretended::start().unwrap();
    let task = task(&pretended, act(&pretended, SCRIPTS, &[0, 1]));
    let mut painter = Painter::with_fonts_of_windows().unwrap();
    painter.resize((680, 900), Dpi::new(96)).unwrap();
    let dialog = task.dialog((680.0, 900.0), &mut painter).unwrap();
    let theme = crate::theme::Theme::plain(Theme::default());
    let drawn = painter.draw_sheet(dialog.sheet(), &theme, dialog.state());
    drawn.unwrap();
    let files = painter.font_files();
    let there = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("Fonts");
    for file in ["segoeui.ttf", "seguiemj.ttf", "msyh.ttc", "malgun.ttf"] {
        // A server may lack some of them.
        assert!(
            files.contains(file) || !there.join(file).exists(),
            "{files:?}"
        );
    }
}

#[test]
fn without_the_fonts_of_windows_nothing_is_asked() {
    let pretended = Pretended::start().unwrap();
    let service = Service::pretended(&pretended.name, &pretended.owner);
    let before = pretended.pc().asked.len();
    for language in [Language::Italian, Language::English] {
        let look = Look {
            theme: Theme::default(),
            language,
        };
        let decision = act(&pretended, LINKED, &[1]);
        let mut told = String::new();
        let painter = Err(windows_core::Error::empty());
        let show = |_, _, _| -> Result<Closed> { panic!("a window") };
        let end = open(service.clone(), decision, look, painter, show, |text, _| {
            told = text.into()
        });
        assert_eq!(end.unwrap(), End::Failed);
        assert!(!told.is_empty() && !told.contains("  "), "{told}");
    }
    assert_eq!(pretended.pc().asked.len(), before);
}
