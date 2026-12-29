//! What became of a decision, from the answer of the service.

use tripwarden_core::Action;
use tripwarden_explain::{Language, Line};
use tripwarden_protocol::{
    ErrorCode, Failure, Outcome as Ending, Response, Run, Setting, Step, UndoResult,
};

use crate::confirm::{error_words, undo_line};
use crate::decision::{Decision, in_order};
use crate::input::Failed;
use crate::lines::{Style, line};
use crate::show;
use crate::views::Tone;
use crate::words::{Words, fill, words};

/// What became of a decision.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct Outcome {
    pub tone: Tone,
    pub title: String,
    /// How each action, or each undoing, ended.
    pub steps: Vec<Ended>,
    pub notes: Vec<String>,
}

/// How one step ended.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct Ended {
    pub tone: Tone,
    pub what: String,
    pub lines: Vec<Line>,
    pub ended: String,
}

/// What became of `decision`. Without an answer, or with one that says nothing about it, that is
/// not known: it is told neither as done nor as failed.
pub fn outcome(
    decision: &Decision,
    answer: &Result<Response, Failed>,
    language: Language,
) -> Outcome {
    let words = words(language);
    let ended = &words.ended;
    let response = match answer {
        Ok(response) => response,
        Err(Failed::NoAnswer) => return not_known(&ended.no_answer, words),
        Err(Failed::Unreadable) => return not_known(&ended.unreadable, words),
    };
    match (decision, response) {
        (_, Response::Error(code)) if may_be_done(decision, *code) => {
            not_known(error_words(*code, words), words)
        }
        (_, Response::Error(code)) => Outcome {
            tone: Tone::Bad,
            title: ended.nothing_done.clone(),
            steps: Vec::new(),
            notes: vec![error_words(*code, words).to_owned()],
        },
        (Decision::Act { actions, .. }, Response::Ran(run)) => ran(actions, run, words),
        (Decision::Undo { steps, .. }, Response::Undone(results)) => undone(steps, results, words),
        (Decision::Restore { .. }, Response::Undone(results)) => match results.as_slice() {
            [UndoResult { failed: None, .. }] => done(&ended.restored, words),
            [
                UndoResult {
                    failed: Some(failure),
                    ..
                },
            ] if !is_unknown(*failure) => {
                let why = failure_words(*failure, None, words);
                Outcome {
                    tone: Tone::Bad,
                    title: ended.not_restored.clone(),
                    steps: Vec::new(),
                    notes: vec![fill(&ended.step_failed, &[("why", &why)])],
                }
            }
            _ => not_known(&ended.step_not_known, words),
        },
        (Decision::Dismiss { .. }, Response::Done) => done(&ended.dismissed, words),
        (Decision::Ignore { .. }, Response::Done) => done(&ended.ignored, words),
        (Decision::Unignore { .. }, Response::Done) => done(&ended.unignored, words),
        (Decision::Delete { .. }, Response::Done) => done(&ended.deleted, words),
        (Decision::Set(setting), Response::Done) => {
            let (Setting::ObserveOnly(on)
            | Setting::FullScriptLogging(on)
            | Setting::HashLists(on)
            | Setting::YaraRules(on)) = setting;
            let note = if *on {
                &ended.turned_on
            } else {
                &ended.turned_off
            };
            done(note, words)
        }
        _ => not_known(&ended.unreadable, words),
    }
}

/// What to say when what a decision is about could not even be read, so that nothing was asked
/// for.
pub fn not_shown(language: Language) -> Outcome {
    let ended = &words(language).ended;
    Outcome {
        tone: Tone::Bad,
        title: ended.not_shown.clone(),
        steps: Vec::new(),
        notes: vec![ended.nothing_shown.clone()],
    }
}

/// Whether something may have been done although the service answered with an error.
fn may_be_done(decision: &Decision, code: ErrorCode) -> bool {
    match code {
        // It is the answer that does not fit, or something broke at a point that is not said.
        ErrorCode::TooLarge | ErrorCode::Internal => true,
        // What is ignored and the findings it closes or opens are recorded one after the other: the
        // first may be there without the second.
        ErrorCode::StorageFull => {
            matches!(
                decision,
                Decision::Ignore { .. } | Decision::Unignore { .. }
            )
        }
        ErrorCode::Changed
        | ErrorCode::NotFound
        | ErrorCode::NotAuthorized
        | ErrorCode::InvalidRequest
        | ErrorCode::ObserveOnly
        | ErrorCode::Busy
        | ErrorCode::ActionRunning
        | ErrorCode::OthersCheck => false,
    }
}

/// Whether the undoing was given up on, or broke down half way: the service tells it with these
/// two errors of Windows, and the change may be undone or not.
fn is_unknown(failure: Failure) -> bool {
    matches!(failure, Failure::Other(258 | 1359))
}

fn done(note: &str, words: &Words) -> Outcome {
    Outcome {
        tone: Tone::Good,
        title: words.ended.all_done.clone(),
        steps: Vec::new(),
        notes: vec![note.to_owned()],
    }
}

fn not_known(why: &str, words: &Words) -> Outcome {
    Outcome {
        tone: Tone::Attention,
        title: words.ended.not_known.clone(),
        steps: Vec::new(),
        notes: vec![why.to_owned(), words.ended.look_first.clone()],
    }
}

fn ran(actions: &[u32], run: &Run, words: &'static Words) -> Outcome {
    let name = |text: &str| show::name(text, usize::MAX, &words.marks);
    let command = |text: &str| show::command(text, &words.marks);
    let style = Style::new(&words.lines, &name, &command, &name);
    let steps = run.steps.iter().map(|step| {
        let told = style.action(&step.action, None);
        let mut lines = told.lines;
        let is_done = step.outcome == Some(Ending::Done);
        if step.can_undo || (is_done && never_undone(&step.action)) {
            lines.push(undo_line(&step.action, words));
        } else if is_done {
            let details = &words.details;
            lines.push(line(&details.can_undo, &*details.undo_never));
        }
        let (tone, ended) = ending(step, words);
        Ended {
            tone,
            what: told.what,
            lines,
            ended,
        }
    });
    // Equal actions are run once, and answered about once.
    let missing = in_order(actions).len().saturating_sub(run.steps.len());
    sum_up(steps.collect(), missing, words)
}

/// Whether nothing is kept to undo an action with, however well it went.
fn never_undone(action: &Action) -> bool {
    matches!(action, Action::TerminateProcess(_) | Action::EnableDefender)
}

fn ending(step: &Step, words: &Words) -> (Tone, String) {
    let ended = &words.ended;
    match step.outcome {
        None => (Tone::Attention, ended.step_not_known.clone()),
        Some(Ending::Done) => (Tone::Good, ended.step_done.clone()),
        Some(Ending::AlreadyGone) => (Tone::Good, ended.step_already_gone.clone()),
        Some(Ending::Failed(failure)) => {
            let why = failure_words(failure, Some(&step.action), words);
            (Tone::Bad, fill(&ended.step_failed, &[("why", &why)]))
        }
    }
}

fn undone(steps: &[u32], results: &[UndoResult], words: &Words) -> Outcome {
    let ended = &words.ended;
    let steps = in_order(steps).into_iter().map(|step| {
        let result = results.iter().find(|result| result.step == step);
        let (tone, how) = match result.map(|result| result.failed) {
            Some(None) => (Tone::Good, ended.step_undone.clone()),
            Some(Some(failure)) if !is_unknown(failure) => {
                let why = failure_words(failure, None, words);
                (Tone::Bad, fill(&ended.step_not_undone, &[("why", &why)]))
            }
            _ => (Tone::Attention, ended.step_not_known.clone()),
        };
        let number = (u64::from(step) + 1).to_string();
        Ended {
            tone,
            what: fill(&ended.step, &[("number", &number)]),
            lines: Vec::new(),
            ended: how,
        }
    });
    sum_up(steps.collect(), 0, words)
}

/// One title for all the steps; `missing` were asked for and are not among them.
fn sum_up(steps: Vec<Ended>, missing: usize, words: &Words) -> Outcome {
    let ended = &words.ended;
    let all = |tone| missing == 0 && steps.iter().all(|step| step.tone == tone);
    let (tone, title) = if steps.iter().all(|step| step.tone == Tone::Attention) {
        (Tone::Attention, &ended.not_known)
    } else if all(Tone::Good) {
        (Tone::Good, &ended.all_done)
    } else if all(Tone::Bad) {
        (Tone::Bad, &ended.nothing_done)
    } else {
        (Tone::Attention, &ended.not_all_done)
    };
    let mut notes = Vec::new();
    if missing > 0 {
        notes.push(ended.missing.of(missing as u64));
    }
    if steps.is_empty() || steps.iter().any(|step| step.tone == Tone::Attention) {
        notes.push(ended.look_first.clone());
    }
    Outcome {
        tone,
        title: title.clone(),
        steps,
        notes,
    }
}

/// Why something was not done, as the end of a sentence. `action` is what was to be done, when it
/// is known.
pub(crate) fn failure_words(failure: Failure, action: Option<&Action>, words: &Words) -> String {
    let failures = &words.failures;
    match failure {
        Failure::AlreadyGone => failures.already_gone.clone(),
        Failure::Changed => failures.changed.clone(),
        // Defender was asked, and is still as it was. Everywhere else it is Tripwarden that does
        // not do what could break Windows or something of another program.
        Failure::Refused
            if matches!(
                action,
                Some(Action::RemoveExclusion { .. } | Action::EnableDefender)
            ) =>
        {
            failures.refused_by_defender.clone()
        }
        Failure::Refused => failures.refused.clone(),
        Failure::Redirected => failures.redirected.clone(),
        Failure::Managed => failures.managed.clone(),
        Failure::NotAllowed => failures.not_allowed.clone(),
        Failure::Other(code) => fill(&failures.other, &[("code", &code.to_string())]),
    }
}
