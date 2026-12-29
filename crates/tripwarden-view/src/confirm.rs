//! What is asked before a decision is carried out, and the request that carries it out.

use std::cell::RefCell;
use std::collections::HashSet;

use tripwarden_core::{
    Action, Clue, Finding, IgnoreScope, Subject, Timestamp, Unexamined, WinPath,
};
use tripwarden_explain::{Context, Language, Line, explain};
use tripwarden_protocol::{
    ErrorCode, FindingView, IgnoreTarget, IgnoredItem, QuarantinedItem, Request, Run, Setting,
    Settings, State, Step,
};

use crate::decision::{Decision, in_order};
use crate::fresh::Fresh;
use crate::lines::{Style, line, scope};
use crate::names::warning;
use crate::show;
use crate::words::{Words, fill, words};

/// What to show before a decision is carried out. Paths are whole: they may take many lines.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct Confirmation {
    /// To be said before everything else: it is no longer what the user saw.
    pub changed: Option<String>,
    pub title: String,
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
    /// The words of the button that goes ahead; `None` when it cannot be done.
    pub confirm: Option<String>,
    /// Why it cannot be done: there exactly when `confirm` is not.
    pub refused: Option<String>,
    /// The words of the button that does nothing, which is the one chosen at first.
    pub cancel: String,
}

/// One of the things to be done.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct Item {
    pub what: String,
    pub lines: Vec<Line>,
}

/// The request that carries out `decision`, for what is in `fresh` and nothing newer; `None` when
/// it cannot be done, as [`confirmation`] explains.
pub fn request(decision: &Decision, fresh: &Fresh) -> Option<Request> {
    let request = match check(decision, fresh).ok()? {
        Checked::Act { view, chosen } => Request::RunActions {
            finding: view.finding.id,
            revision: view.revision,
            actions: chosen.into_iter().map(|(position, _)| position).collect(),
        },
        Checked::Dismiss(view) => Request::Dismiss {
            finding: view.finding.id,
            revision: view.revision,
        },
        Checked::Ignore {
            view, clue, target, ..
        } => Request::AddIgnored {
            finding: view.finding.id,
            revision: view.revision,
            clue,
            target,
        },
        Checked::Unignore(item) => Request::RemoveIgnored { item: item.item },
        Checked::Undo { run, chosen } => Request::Undo {
            run: run.run,
            steps: chosen.into_iter().map(|(position, _)| position).collect(),
        },
        Checked::Restore(item) => Request::RestoreQuarantined { item: item.item },
        Checked::Delete(item) => Request::DeleteQuarantined { item: item.item },
        Checked::Set(setting) => Request::ChangeSetting(setting),
    };
    Some(request)
}

/// A decision that can be carried out, with what it is about.
enum Checked<'a> {
    Act {
        view: &'a FindingView,
        chosen: Vec<(u32, &'a Action)>,
    },
    Dismiss(&'a FindingView),
    Ignore {
        view: &'a FindingView,
        clue: u32,
        target: IgnoreTarget,
        scope: IgnoreScope,
    },
    Unignore(&'a IgnoredItem),
    Undo {
        run: &'a Run,
        chosen: Vec<(u32, &'a Step)>,
    },
    Restore(&'a QuarantinedItem),
    Delete(&'a QuarantinedItem),
    Set(Setting),
}

/// Why a decision cannot be carried out.
enum Refusal {
    Missing,
    Closed,
    ObserveOnly,
    NoSuchChoice,
    NothingToUndo,
    CannotIgnore(IgnoreTarget),
    Already(bool),
    /// What was read is about something else.
    Unexpected,
    Service(ErrorCode),
}

impl Refusal {
    fn words(self, words: &Words) -> &str {
        let refused = &words.refused;
        match self {
            Self::Missing => &refused.missing,
            Self::Closed => &refused.closed,
            Self::ObserveOnly => &refused.observe_only,
            Self::NoSuchChoice => &refused.no_such_choice,
            Self::NothingToUndo => &refused.nothing_to_undo,
            Self::CannotIgnore(IgnoreTarget::Item) => &refused.cannot_ignore,
            Self::CannotIgnore(IgnoreTarget::Folder) => &refused.cannot_ignore_folder,
            Self::Already(true) => &refused.already_on,
            Self::Already(false) => &refused.already_off,
            Self::Unexpected => &refused.unexpected,
            Self::Service(code) => error_words(code, words),
        }
    }
}

pub(crate) fn error_words(code: ErrorCode, words: &Words) -> &str {
    let errors = &words.errors;
    match code {
        ErrorCode::Changed => &errors.changed,
        ErrorCode::NotFound => &errors.not_found,
        ErrorCode::NotAuthorized => &errors.not_authorized,
        ErrorCode::InvalidRequest => &errors.invalid_request,
        ErrorCode::ObserveOnly => &errors.observe_only,
        ErrorCode::Busy => &errors.busy,
        ErrorCode::ActionRunning => &errors.action_running,
        ErrorCode::OthersCheck => &errors.others_check,
        ErrorCode::StorageFull => &errors.storage_full,
        ErrorCode::TooLarge => &errors.too_large,
        ErrorCode::Internal => &errors.internal,
    }
}

/// Whether `decision` can be carried out on what was just read. Both the question and the request
/// come from here, so that nothing is asked for that was not shown.
fn check<'a>(decision: &Decision, fresh: &'a Fresh) -> Result<Checked<'a>, Refusal> {
    match (decision, fresh) {
        (_, Fresh::Missing) => Err(Refusal::Missing),
        (_, Fresh::Refused(code)) => Err(Refusal::Service(*code)),
        (
            Decision::Act {
                finding, actions, ..
            },
            Fresh::Finding { view, settings },
        ) if view.finding.id == *finding => {
            open(view)?;
            if settings.observe_only {
                return Err(Refusal::ObserveOnly);
            }
            let chosen = chosen(actions, &view.finding.actions)?;
            Ok(Checked::Act { view, chosen })
        }
        (Decision::Dismiss { finding, .. }, Fresh::Finding { view, .. })
            if view.finding.id == *finding =>
        {
            open(view)?;
            Ok(Checked::Dismiss(view))
        }
        // Also of a closed finding, which would open again: the service allows it.
        (
            Decision::Ignore {
                finding,
                clue,
                target,
                ..
            },
            Fresh::Finding { view, .. },
        ) if view.finding.id == *finding => {
            let found: &Clue = at(&view.finding.clues, *clue).ok_or(Refusal::NoSuchChoice)?;
            let scope = scope(&view.finding, found, *target == IgnoreTarget::Folder);
            Ok(Checked::Ignore {
                view,
                clue: *clue,
                target: *target,
                scope: scope.ok_or(Refusal::CannotIgnore(*target))?,
            })
        }
        (Decision::Unignore { item }, Fresh::Ignored(found)) if found.item == *item => {
            Ok(Checked::Unignore(found))
        }
        (Decision::Undo { run, steps }, Fresh::Run(found)) if found.run == *run => {
            let chosen = chosen(steps, &found.steps)?;
            if !chosen.iter().any(|(_, step)| can_undo(step)) {
                return Err(Refusal::NothingToUndo);
            }
            Ok(Checked::Undo { run: found, chosen })
        }
        (Decision::Restore { item }, Fresh::Quarantined(found)) if found.item == *item => {
            Ok(Checked::Restore(found))
        }
        (Decision::Delete { item }, Fresh::Quarantined(found)) if found.item == *item => {
            Ok(Checked::Delete(found))
        }
        (Decision::Set(setting), Fresh::Settings(settings)) => {
            let (now, wanted) = change(*setting, settings);
            if now == wanted {
                return Err(Refusal::Already(now));
            }
            Ok(Checked::Set(*setting))
        }
        _ => Err(Refusal::Unexpected),
    }
}

fn open(view: &FindingView) -> Result<(), Refusal> {
    match view.state {
        State::Open | State::SetAside => Ok(()),
        State::Resolved | State::Ignored | State::Superseded | State::Dismissed => {
            Err(Refusal::Closed)
        }
    }
}

fn at<T>(items: &[T], position: u32) -> Option<&T> {
    items.get(usize::try_from(position).ok()?)
}

/// What is at the `positions`, each once and in order. All of them must be there.
fn chosen<'a, T>(positions: &[u32], items: &'a [T]) -> Result<Vec<(u32, &'a T)>, Refusal> {
    if positions.is_empty() {
        return Err(Refusal::NoSuchChoice);
    }
    in_order(positions)
        .into_iter()
        .map(|position| Some((position, at(items, position)?)))
        .collect::<Option<_>>()
        .ok_or(Refusal::NoSuchChoice)
}

fn can_undo(step: &Step) -> bool {
    step.can_undo && !step.undone
}

/// How a setting is now, and how it is wanted.
fn change(setting: Setting, settings: &Settings) -> (bool, bool) {
    match setting {
        Setting::ObserveOnly(on) => (settings.observe_only, on),
        Setting::FullScriptLogging(on) => (settings.full_script_logging, on),
        Setting::HashLists(on) => (settings.hash_lists, on),
        Setting::YaraRules(on) => (settings.yara_rules, on),
    }
}

/// What to show before `decision` is confirmed, from what was just read again.
///
/// Paths are whole and real, cleaned but never shortened and with the name of the user in them:
/// a yes is decided on those.
pub fn confirmation(decision: &Decision, fresh: &Fresh, language: Language) -> Confirmation {
    let words = words(language);
    let changed = has_changed(decision, fresh).then(|| words.asked.changed.clone());
    let checked = match check(decision, fresh) {
        Ok(checked) => checked,
        Err(refusal) => {
            return Confirmation {
                changed,
                title: words.asked.impossible.clone(),
                items: Vec::new(),
                warnings: Vec::new(),
                confirm: None,
                refused: Some(refusal.words(words).to_owned()),
                cancel: words.buttons.close.clone(),
            };
        }
    };
    let name = |text: &str| show::name(text, usize::MAX, &words.marks);
    let command = |text: &str| show::command(text, &words.marks);
    // Whatever path is shown, what is odd in it is said.
    let odd = RefCell::new(Vec::new());
    let path = |text: &str| {
        if let Some(warning) = warning(text, words)
            && !odd.borrow().contains(&warning)
        {
            odd.borrow_mut().push(warning);
        }
        name(text)
    };
    let asking = Asking {
        words,
        style: Style::new(&words.lines, &name, &command, &path),
        language,
    };
    let Question {
        title,
        items,
        warnings,
        confirm,
    } = asking.question(&checked);
    let mut all = odd.take();
    all.extend(warnings);
    Confirmation {
        changed,
        title,
        items,
        warnings: all,
        confirm: Some(confirm),
        refused: None,
        cancel: words.buttons.cancel.clone(),
    }
}

fn has_changed(decision: &Decision, fresh: &Fresh) -> bool {
    match (decision, fresh) {
        (
            Decision::Act { revision, .. }
            | Decision::Dismiss { revision, .. }
            | Decision::Ignore { revision, .. },
            Fresh::Finding { view, .. },
        ) => view.revision != *revision,
        _ => false,
    }
}

struct Question {
    title: String,
    items: Vec<Item>,
    warnings: Vec<String>,
    confirm: String,
}

struct Asking<'a> {
    words: &'static Words,
    style: Style<'a>,
    language: Language,
}

impl Asking<'_> {
    fn question(&self, checked: &Checked) -> Question {
        let (asked, buttons) = (&self.words.asked, &self.words.buttons);
        let warnings = &self.words.warnings;
        match checked {
            Checked::Act { view, chosen } => self.act(&view.finding, chosen),
            Checked::Dismiss(view) => Question {
                title: asked.dismiss.clone(),
                items: vec![self.whole_finding(&view.finding)],
                warnings: vec![warnings.dismiss.clone()],
                confirm: buttons.dismiss.clone(),
            },
            Checked::Ignore { view, scope, .. } => {
                let mut item = self.covered(scope);
                let file = match scope {
                    IgnoreScope::File { path, .. } => Some(path),
                    IgnoreScope::Autostart(entry) => entry.target.as_ref(),
                    _ => None,
                };
                if let Some(file) = file {
                    item.lines.extend(self.known(file, &view.finding));
                }
                Question {
                    title: asked.ignore.clone(),
                    items: vec![item],
                    warnings: vec![warnings.ignore.clone(), warnings.ignore_closes.clone()],
                    confirm: buttons.ignore.clone(),
                }
            }
            Checked::Unignore(item) => Question {
                title: asked.unignore.clone(),
                items: vec![self.covered(&item.entry.scope)],
                warnings: Vec::new(),
                confirm: buttons.unignore.clone(),
            },
            Checked::Undo { chosen, .. } => self.undo(chosen),
            Checked::Restore(item) => Question {
                title: asked.restore.clone(),
                items: vec![self.held(item, &self.words.putting_back.quarantine)],
                warnings: vec![warnings.restore.clone()],
                confirm: buttons.restore.clone(),
            },
            Checked::Delete(item) => Question {
                title: asked.delete.clone(),
                items: vec![self.held(item, &self.words.details.delete)],
                warnings: vec![warnings.delete.clone()],
                confirm: buttons.delete.clone(),
            },
            Checked::Set(setting) => self.set(*setting),
        }
    }

    fn act(&self, finding: &Finding, chosen: &[(u32, &Action)]) -> Question {
        let mut warnings = Vec::new();
        let mut warn = |warning: String| {
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        };
        let mut items = Vec::new();
        for (_, action) in chosen {
            let told = self.style.action(action, Some(finding));
            let mut lines = told.lines;
            if let Some(file) = finding.program_of(action) {
                lines.extend(self.known(file, finding));
            }
            lines.push(undo_line(action, self.words));
            told.warning.into_iter().for_each(&mut warn);
            if matches!(action, Action::TerminateProcess(_)) {
                warn(self.words.warnings.unsaved.clone());
            }
            items.push(Item {
                what: told.what,
                lines,
            });
        }
        let count = items.len() as u64;
        Question {
            title: self.words.asked.act.of(count),
            items,
            warnings,
            confirm: self.words.buttons.act.of(count),
        }
    }

    fn undo(&self, chosen: &[(u32, &Step)]) -> Question {
        let (details, back) = (&self.words.details, &self.words.putting_back);
        let items: Vec<Item> = chosen
            .iter()
            .map(|(_, step)| {
                let what = match step.action {
                    Action::TerminateProcess(_) => &back.terminate,
                    Action::Quarantine { .. } => &back.quarantine,
                    Action::RemoveAutostart(_) => &back.autostart,
                    Action::RemoveExclusion { .. } => &back.exclusion,
                    Action::EnableDefender => &back.defender,
                };
                let mut lines = self.style.action(&step.action, None).lines;
                if step.undone {
                    lines.push(line(&details.can_undo, &*details.undone_already));
                } else if !step.can_undo {
                    lines.push(line(&details.can_undo, &*details.undo_never));
                }
                Item {
                    what: what.clone(),
                    lines,
                }
            })
            .collect();
        let count = items.len() as u64;
        let left = chosen.iter().filter(|(_, step)| !can_undo(step)).count() as u64;
        let mut warnings = vec![self.words.warnings.undo.clone()];
        if left > 0 {
            warnings.push(self.words.warnings.undo_partly.of(left));
        }
        Question {
            title: self.words.asked.undo.of(count),
            items,
            warnings,
            confirm: self.words.buttons.undo.of(count),
        }
    }

    fn set(&self, setting: Setting) -> Question {
        let texts = &self.words.settings;
        let (name, when_on, when_off, on) = match setting {
            Setting::ObserveOnly(on) => (
                &texts.observe_only,
                &texts.observe_only_on,
                &texts.observe_only_off,
                on,
            ),
            Setting::FullScriptLogging(on) => (
                &texts.script_logging,
                &texts.script_logging_on,
                &texts.script_logging_off,
                on,
            ),
            Setting::HashLists(on) => (
                &texts.hash_lists,
                &texts.hash_lists_on,
                &texts.hash_lists_off,
                on,
            ),
            Setting::YaraRules(on) => (
                &texts.yara_rules,
                &texts.yara_rules_on,
                &texts.yara_rules_off,
                on,
            ),
        };
        let (asked, buttons) = (&self.words.asked, &self.words.buttons);
        let (title, what, confirm) = if on {
            (&asked.turn_on, when_on, &buttons.turn_on)
        } else {
            (&asked.turn_off, when_off, &buttons.turn_off)
        };
        let mut warnings = Vec::new();
        if setting == Setting::ObserveOnly(false) {
            warnings.push(self.words.warnings.observe_only_off.clone());
        }
        Question {
            title: fill(title, &[("name", name)]),
            items: vec![Item {
                what: what.clone(),
                lines: Vec::new(),
            }],
            warnings,
            confirm: confirm.clone(),
        }
    }

    fn covered(&self, scope: &IgnoreScope) -> Item {
        let told = self.style.scope(scope);
        Item {
            what: told.what,
            lines: told.lines,
        }
    }

    fn held(&self, item: &QuarantinedItem, what: &str) -> Item {
        let (lines, details) = (&self.words.lines, &self.words.details);
        Item {
            what: what.to_owned(),
            lines: vec![
                line(&lines.file, self.style.path(&item.path)),
                line(&details.held_since, self.style.time(item.at)),
                line(&details.size, details.bytes.of(item.size)),
                line(&lines.sha256, item.sha256.to_string()),
            ],
        }
    }

    /// What a finding is about: in a few words, then with every name whole.
    fn whole_finding(&self, finding: &Finding) -> Item {
        let context = Context {
            user_name: String::new(),
            computer_name: String::new(),
            now: Timestamp(0),
            utc_offset_minutes: 0,
            language: self.language,
        };
        let told = explain(finding, &context);
        let mut lines = vec![line(&self.words.details.happened, told.summary)];
        let mut seen = HashSet::new();
        for clue in &finding.clues {
            for about in self.about(&clue.subject, finding) {
                if seen.insert((about.label.clone(), about.value.clone())) {
                    lines.push(about);
                }
            }
        }
        Item {
            what: told.title,
            lines,
        }
    }

    fn about(&self, subject: &Subject, finding: &Finding) -> Vec<Line> {
        let words = &self.words.lines;
        let file = |label: &str, path: &WinPath| {
            let mut lines = vec![line(label, self.style.path(path))];
            lines.extend(self.known(path, finding));
            lines
        };
        match subject {
            Subject::Process(key) => {
                let run = finding.programs.iter().find(|run| run.process == *key);
                let image = run.and_then(|run| run.image.as_ref());
                image.map(|image| file(&words.path, image))
            }
            .unwrap_or_default(),
            Subject::File(path) => file(&words.file, path),
            Subject::Exclusion { kind, value } => self.style.exclusion(*kind, value),
            Subject::Autostart(entry) => self.style.autostart(entry),
            Subject::Extension(found) => self.style.extension(found),
            Subject::Proxy(found) => self.style.proxy(found),
            Subject::Hosts(found) => self.style.hosts(found),
            Subject::Shortcut(found) => self.style.shortcut(found),
            Subject::FolderUnread { location, .. } => {
                vec![line(&words.folder, self.style.path(location))]
            }
            // The summary says all there is to say.
            Subject::Defender | Subject::HostsUnread(_) | Subject::Tripwarden => Vec::new(),
        }
    }

    /// Where a file really is, and that what is known of it is no longer from now.
    fn known(&self, file: &WinPath, finding: &Finding) -> Vec<Line> {
        let details = &self.words.details;
        let mut lines = Vec::new();
        let mut add = |line: Line| {
            if !lines.contains(&line) {
                lines.push(line);
            }
        };
        for facts in finding.facts() {
            if facts.path != *file && facts.on_disk() != file {
                continue;
            }
            if facts.on_disk() != file {
                add(line(&details.real_path, self.style.path(facts.on_disk())));
            }
            if let Some(why) = facts.unreadable_now() {
                let why = match why {
                    Unexamined::TooLarge => &details.stale_too_large,
                    Unexamined::Held => &details.stale_held,
                    Unexamined::Unreadable => &details.stale_unreadable,
                };
                add(line(&details.stale, &**why));
            }
        }
        lines
    }
}

/// Whether an action can be undone once it is done.
pub(crate) fn undo_line(action: &Action, words: &Words) -> Line {
    let details = &words.details;
    let can = match action {
        Action::TerminateProcess(_) => &details.undo_terminate,
        Action::Quarantine { .. } => &details.undo_quarantine,
        Action::RemoveAutostart(_) => &details.undo_autostart,
        Action::RemoveExclusion { .. } => &details.undo_exclusion,
        Action::EnableDefender => &details.undo_defender,
    };
    line(&details.can_undo, &**can)
}
