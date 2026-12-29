//! Proposed actions and the clues the user chose to ignore.

use tripwarden_core::{
    Action, AutostartEntry, BrowserExtension, Clue, FileFacts, IgnoreScope, Level, Program, RuleId,
    Signature, Subject, Unexamined, Weight, WinPath,
};

use crate::definitions::{
    has_parent_step, is_abused_tool, is_critical_process, is_interpreter, is_on_drive, program_name,
};
use crate::engine::{Entry, RulesEngine, Setting, is_unsigned, signature};
use crate::places::normal_host;

impl RulesEngine {
    /// Actions that undo what the clues describe. Nothing is proposed for programs that were only
    /// running at the time, for separators, or for anything already undone.
    pub(crate) fn actions(
        &self,
        level: Level,
        clues: &[Clue],
        programs: &[Program],
    ) -> Vec<Action> {
        if level == Level::Info {
            return Vec::new();
        }
        let mut terminate = Vec::new();
        let mut quarantine = Vec::new();
        let mut settings = Vec::new();

        for program in programs.iter().filter(|program| !program.suspected) {
            let Some(image) = &program.image else {
                continue;
            };
            let facts = program.facts.as_ref();
            let real = facts.and_then(|facts| facts.real_path.as_deref());
            if self.separates(program.process)
                || real.is_some_and(|real| self.config.separators.contains(real))
            {
                continue;
            }
            let known = is_known_malware(clues, &Subject::Process(program.process))
                && signature(facts) != Some(&Signature::Microsoft);
            if known || is_unsigned(facts) {
                quarantine.extend(self.quarantine(facts, clues));
            }
            // Also when what it started from is gone or another file by now.
            let unwanted = known
                || is_unsigned(facts)
                || facts.is_some_and(|facts| self.started_hidden(facts, clues));
            let name = program_name(image);
            let critical = |path: &WinPath| {
                is_critical_process(program_name(path))
                    && self.config.folders.may_be_in_windows(path)
            };
            if (unwanted || is_interpreter(name) || is_abused_tool(name))
                && self.is_alive(program.process)
                && !critical(image)
                && !real.is_some_and(critical)
            {
                terminate.push(Action::TerminateProcess(program.process));
            }
        }

        for clue in clues {
            match &clue.subject {
                Subject::Tripwarden => {}
                // Nothing here can be undone yet.
                Subject::Process(_)
                | Subject::Extension(_)
                | Subject::Proxy(_)
                | Subject::Hosts(_)
                | Subject::Shortcut(_)
                | Subject::HostsUnread(_)
                | Subject::FolderUnread { .. } => {}
                Subject::File(path) => {
                    let facts = self.facts_of(path);
                    let facts = facts.map(|facts| self.last_read(facts, clues));
                    if is_unsigned(facts) || is_known_malware(clues, &clue.subject) {
                        quarantine.extend(self.quarantine(facts, clues));
                    }
                }
                Subject::Autostart(entry) => {
                    if self.is_configured(entry) {
                        settings.push(Action::RemoveAutostart(entry.clone()));
                    }
                    let facts = entry.target.as_ref().and_then(|path| self.facts_of(path));
                    let facts = facts.map(|facts| self.last_read(facts, clues));
                    if is_unsigned(facts) {
                        quarantine.extend(self.quarantine(facts, clues));
                    }
                }
                Subject::Exclusion { kind, value } => {
                    let worth_removing =
                        clue.rule == RuleId::DefenderWeakened || level == Level::High;
                    if worth_removing && self.is_set(clue) {
                        settings.push(Action::RemoveExclusion {
                            kind: *kind,
                            value: value.clone(),
                        });
                    }
                }
                Subject::Defender => {
                    if clue.rule == RuleId::DefenderWeakened && self.is_set(clue) {
                        settings.push(Action::EnableDefender);
                    }
                }
            }
        }

        let mut actions: Vec<Action> = Vec::new();
        for action in terminate.into_iter().chain(quarantine).chain(settings) {
            if !actions.contains(&action) {
                actions.push(action);
            }
        }
        actions
    }

    /// Quarantine of a file, only when its content is known and it cannot be part of Windows,
    /// neither by the path it was seen by nor where it is. It is taken from where it is.
    ///
    /// Behind a link, only for what is in the file. Anybody can link a folder of theirs to one of
    /// somebody else: the place of the link, and the lack of a signature, would have the user
    /// take away a file that whoever made the link could not touch.
    fn quarantine(&self, facts: Option<&FileFacts>, clues: &[Clue]) -> Option<Action> {
        let facts = facts?;
        if !self.may_be_there(facts) {
            return None;
        }
        if facts.real_path.is_some() && !self.is_bad_inside(facts, clues) {
            return None;
        }
        let signature = facts.signature.as_ref()?;
        let free = |path: &WinPath| {
            !path.lossy
                && !self.config.folders.may_be_in_windows(path)
                // A separator the user added, however the finding comes to name its file.
                && !self.config.separators.contains(path)
        };
        let allowed = *signature != Signature::Microsoft
            && free(&facts.path)
            // A volume with no letter has no path to take the file from.
            && facts.real_path.as_deref().is_none_or(|real| is_on_drive(real) && free(real));
        allowed.then_some(Action::Quarantine {
            path: facts.on_disk().clone(),
            sha256: facts.sha256?,
        })
    }

    /// What is known of a file: of malware that cannot be read any more, what was read before,
    /// because hiding its content must not save it.
    fn last_read<'a>(&'a self, facts: &'a FileFacts, clues: &[Clue]) -> &'a FileFacts {
        let before = self.before_it_was_hidden(facts);
        before
            .filter(|before| self.is_bad_inside(before, clues))
            .unwrap_or(facts)
    }

    /// Makes what a finding shows of a file what its actions go by: when the file cannot be read,
    /// that is what was read before, and the facts say so.
    pub(crate) fn show_last_read(&self, facts: &mut FileFacts, clues: &[Clue]) {
        let shown = self.last_read(facts, clues);
        if shown != facts && self.may_be_there(shown) {
            *facts = shown.clone();
        }
        if facts.sha256.is_none() || facts.signature.is_none() {
            return;
        }
        let now = self.facts_of(&facts.path);
        if self.is_missing(&facts.path) {
            facts.unexamined = Some(Unexamined::Unreadable);
        } else if let Some(now) = now.filter(|now| now.sha256.is_none()) {
            facts.unexamined = now.unexamined;
        }
    }

    /// Whether a program was started from a file that nobody could read, where the finding says
    /// that something bad was.
    fn started_hidden(&self, facts: &FileFacts, clues: &[Clue]) -> bool {
        facts.sha256.is_none()
            && facts.unexamined.is_some()
            && self.is_about_content(&facts.path, clues)
    }

    /// Whether a clue of the finding is about what is in this file, and something was found in
    /// this very content: the link may have led to another file then.
    fn is_bad_inside(&self, facts: &FileFacts, clues: &[Clue]) -> bool {
        self.was_found_bad(facts) && self.is_about_content(&facts.path, clues)
    }

    fn is_about_content(&self, file: &WinPath, clues: &[Clue]) -> bool {
        clues.iter().any(|clue| {
            matches!(clue.rule, RuleId::KnownMalware | RuleId::YaraMatch)
                && match &clue.subject {
                    Subject::File(path) => path == file,
                    Subject::Process(key) => self
                        .program_file(*key)
                        .is_some_and(|(image, _)| image == file),
                    _ => false,
                }
        })
    }

    /// Whether the user asked not to be told about this clue.
    pub(crate) fn is_ignored(&self, entry: &Entry) -> bool {
        let clue = &entry.clue;
        self.config
            .ignored
            .iter()
            .filter(|ignored| ignored.rule == clue.rule)
            .any(|ignored| match (&ignored.scope, &clue.subject) {
                (IgnoreScope::Autostart(ignored), Subject::Autostart(entry)) => {
                    same_autostart(ignored, entry)
                }
                (
                    IgnoreScope::Exclusion { kind, value },
                    Subject::Exclusion {
                        kind: clue_kind,
                        value: clue_value,
                    },
                ) => Setting::exclusion(*kind, value) == Setting::exclusion(*clue_kind, clue_value),
                (IgnoreScope::File { path, sha256 }, _) => {
                    self.responsible_file(clue).is_some_and(|(image, facts)| {
                        image == path && facts.and_then(|facts| facts.sha256) == Some(*sha256)
                    })
                }
                (IgnoreScope::Folder(folder), _) => {
                    clue.weight < Weight::Strong
                        && self.responsible_file(clue).is_some_and(|(image, _)| {
                            !has_parent_step(image) && image.starts_with_folder(&folder.text)
                        })
                }
                (scope, subject) => names_setting(scope, subject),
            })
    }

    /// Whether the ignore list names this rule by file or folder, and the file it would be
    /// matched against is not fully known yet.
    pub(crate) fn may_be_ignored_later(&self, entry: &Entry) -> bool {
        let clue = &entry.clue;
        self.config.ignored.iter().any(|ignored| {
            ignored.rule == clue.rule
                && matches!(
                    ignored.scope,
                    IgnoreScope::File { .. } | IgnoreScope::Folder(_)
                )
        }) && self
            .responsible_file(clue)
            .and_then(|(_, facts)| facts?.sha256)
            .is_none()
    }

    /// The file the user can ignore for a clue: the program itself, or the one that started it
    /// when the clue is about how a Windows tool is used.
    fn responsible_file<'a>(
        &'a self,
        clue: &'a Clue,
    ) -> Option<(&'a WinPath, Option<&'a FileFacts>)> {
        if matches!(
            clue.rule,
            RuleId::AutostartUnsigned
                | RuleId::AutostartHiddenInterpreter
                | RuleId::DefenderNarrowExclusion
                | RuleId::DefenderWeakened
                | RuleId::RecurringDetection
                | RuleId::FindingsFlood
        ) {
            return None;
        }
        let by_parent = is_about_starter(clue.rule);
        match &clue.subject {
            Subject::Process(key) if by_parent => self.program_file(self.parent_of(*key)?),
            Subject::Process(key) => self.program_file(*key),
            Subject::File(path) if !by_parent => Some((path, self.facts_of(path))),
            _ => None,
        }
    }
}

/// Whether what the user ignores is the extension, proxy, line of the `hosts` file or shortcut
/// that a clue is about. The service asks too, to close what was ignored.
pub fn names_setting(scope: &IgnoreScope, subject: &Subject) -> bool {
    match (scope, subject) {
        (IgnoreScope::Extension(ignored), Subject::Extension(extension)) => {
            same_extension(ignored, extension)
        }
        (IgnoreScope::Proxy(ignored), Subject::Proxy(proxy)) => {
            Setting::proxy(ignored) == Setting::proxy(proxy)
                && ignored.local_program == proxy.local_program
        }
        (IgnoreScope::Hosts(ignored), Subject::Hosts(line)) => {
            normal_host(&ignored.host) == normal_host(&line.host)
                && ignored.address.trim().eq_ignore_ascii_case(&line.address)
        }
        (IgnoreScope::Shortcut(ignored), Subject::Shortcut(shortcut)) => {
            Setting::shortcut(ignored) == Setting::shortcut(shortcut)
                && ignored.target == shortcut.target
                && ignored.arguments.eq_ignore_ascii_case(&shortcut.arguments)
        }
        _ => false,
    }
}

/// Rules about how a Windows tool is used, which the user ignores by the program that uses it.
pub(crate) fn is_about_starter(rule: RuleId) -> bool {
    matches!(
        rule,
        RuleId::AbusedWindowsTool
            | RuleId::SuspiciousPowershell
            | RuleId::DocumentSpawnsInterpreter
    )
}

/// Same extension from the same place, ignoring case.
fn same_extension(first: &BrowserExtension, second: &BrowserExtension) -> bool {
    let url = |extension: &BrowserExtension| extension.update_url.as_deref().map(str::to_lowercase);
    Setting::extension(first) == Setting::extension(second) && url(first) == url(second)
}

fn is_known_malware(clues: &[Clue], subject: &Subject) -> bool {
    clues
        .iter()
        .any(|clue| clue.rule == RuleId::KnownMalware && clue.subject == *subject)
}

/// Same place and same command, ignoring case.
fn same_autostart(first: &AutostartEntry, second: &AutostartEntry) -> bool {
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    first.kind == second.kind
        && same(&first.location, &second.location)
        && same(&first.name, &second.name)
        && same(&first.command, &second.command)
        && first.target == second.target
}
