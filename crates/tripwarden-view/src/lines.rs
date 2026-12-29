//! What an action is about and what an ignored thing covers, one value on a line: the same lines
//! for the terminal and for the window, each with its own words.

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, BrowserExtension, BrowserShortcut, Clue, ExclusionKind,
    ExtensionSource, Finding, HostsEntry, IgnoreScope, ProcessKey, Program, ProxyKind,
    ProxySetting, RuleId, Sha256, Subject, Timestamp, UserScope, Weight, WinPath,
};
use tripwarden_explain::Line;

use crate::words::{Lines, fill, terminal};

/// How text from the PC is made safe to show.
pub type Show<'a> = &'a dyn Fn(&str) -> String;

/// The words to use, and how to show what comes from the PC, which is hostile.
///
/// ```
/// use tripwarden_core::ExclusionKind;
/// use tripwarden_view::lines::{Style, text};
///
/// let show = |text: &str| text.escape_debug().to_string();
/// let lines = Style::terminal(&show, &show).exclusion(ExclusionKind::Path, "a\nb");
/// assert_eq!(text(lines), ["excluded path: a\\nb"]);
/// ```
#[derive(Clone, Copy)]
pub struct Style<'a> {
    words: &'static Lines,
    name: Show<'a>,
    command: Show<'a>,
    path: Show<'a>,
}

/// Something said in a few words, and what it is about.
#[derive(Debug, Clone, PartialEq)]
pub struct Told {
    pub what: String,
    pub lines: Vec<Line>,
    /// What stops working because of it.
    pub warning: Option<String>,
}

impl Told {
    /// As the terminal writes it: what it is first, then a line for each value.
    pub fn into_text(self) -> Vec<String> {
        let mut out = vec![self.what];
        out.extend(text(self.lines));
        out.extend(self.warning);
        out
    }
}

/// Lines as the terminal writes them: its labels bring their own colon.
pub fn text(lines: Vec<Line>) -> Vec<String> {
    let lines = lines.into_iter();
    lines
        .map(|Line { label, value }| format!("{label} {value}"))
        .collect()
}

pub(crate) fn line(label: &str, value: impl Into<String>) -> Line {
    Line {
        label: label.to_owned(),
        value: value.into(),
    }
}

impl<'a> Style<'a> {
    /// The words of the terminal. `name` shows names and paths, `command` command lines and
    /// other long values.
    pub fn terminal(name: Show<'a>, command: Show<'a>) -> Self {
        Self::new(terminal(), name, command, name)
    }

    /// `path` shows what is surely a path; `name` every other name.
    pub(crate) fn new(
        words: &'static Lines,
        name: Show<'a>,
        command: Show<'a>,
        path: Show<'a>,
    ) -> Self {
        Self {
            words,
            name,
            command,
            path,
        }
    }

    /// What an action does, and its target as `finding` knows it.
    pub fn action(&self, action: &Action, finding: Option<&Finding>) -> Told {
        let words = self.words;
        let (what, lines) = match action {
            Action::TerminateProcess(key) => {
                let values = [
                    ("pid", key.pid.to_string()),
                    ("started", self.time(key.started)),
                ];
                let values = values
                    .each_ref()
                    .map(|(name, value)| (*name, value.as_str()));
                let found = finding.and_then(|finding| program(finding, *key));
                (
                    fill(&words.terminate, &values),
                    found.map(|found| self.program(found)).unwrap_or_default(),
                )
            }
            Action::Quarantine { path, sha256 } => {
                let mut lines = vec![line(&words.file, self.path(path))];
                let links = seen_as(finding, path);
                lines.extend(links.map(|link| line(&words.seen_as, self.path(link))));
                lines.push(line(&words.sha256, sha256.to_string()));
                // What the action goes by was read before.
                if finding.is_some_and(|finding| finding.unreadable_now(action).is_some()) {
                    lines.push(line(&words.unreadable, &*words.unreadable_moved));
                }
                (words.quarantine.clone(), lines)
            }
            Action::RemoveAutostart(entry) => {
                (words.remove_autostart.clone(), self.autostart(entry))
            }
            Action::RemoveExclusion { kind, value } => {
                (words.remove_exclusion.clone(), self.exclusion(*kind, value))
            }
            Action::EnableDefender => (words.enable_defender.clone(), Vec::new()),
        };
        let breaks = finding.is_some_and(|finding| finding.breaks_proxy(action));
        let warning = breaks.then(|| match action {
            // Without its autostart the program goes on until Windows starts again.
            Action::RemoveAutostart(_) => words.proxy_left_at_start.clone(),
            _ => words.proxy_left.clone(),
        });
        Told {
            what,
            lines,
            warning,
        }
    }

    fn program(&self, program: &Program) -> Vec<Line> {
        let words = self.words;
        let image = program.image.as_ref();
        let mut lines: Vec<Line> = image
            .map(|image| line(&words.path, self.path(image)))
            .into_iter()
            .collect();
        if let Some(command) = &program.command_line {
            lines.push(line(&words.command, (self.command)(command)));
            // On a line of its own, which no command line can fake.
            if program.command_omitted > 0 {
                let missing = u64::from(program.command_omitted);
                lines.push(line(&words.command_missing, words.characters.of(missing)));
            }
        }
        lines
    }

    /// What an ignored thing covers.
    pub fn scope(&self, scope: &IgnoreScope) -> Told {
        let words = self.words;
        let (what, lines) = match scope {
            IgnoreScope::File { path, sha256 } => (
                &words.scope_file,
                vec![
                    line(&words.file, self.path(path)),
                    line(&words.sha256, sha256.to_string()),
                ],
            ),
            IgnoreScope::Folder(folder) => (
                &words.scope_folder,
                vec![line(&words.folder, self.path(folder))],
            ),
            IgnoreScope::Autostart(entry) => (&words.scope_autostart, self.autostart(entry)),
            IgnoreScope::Exclusion { kind, value } => {
                (&words.scope_exclusion, self.exclusion(*kind, value))
            }
            IgnoreScope::Extension(found) => (&words.scope_extension, self.extension(found)),
            IgnoreScope::Proxy(found) => (&words.scope_proxy, self.proxy(found)),
            IgnoreScope::Hosts(found) => (&words.scope_hosts, self.hosts(found)),
            IgnoreScope::Shortcut(found) => (&words.scope_shortcut, self.shortcut(found)),
        };
        Told {
            what: what.clone(),
            lines,
            warning: None,
        }
    }

    pub fn path(&self, path: &WinPath) -> String {
        let shown = (self.path)(&path.text);
        if path.lossy {
            return fill(&self.words.lossy, &[("path", &shown)]);
        }
        shown
    }

    pub(crate) fn time(&self, at: Timestamp) -> String {
        if at.rfc3339().is_none() {
            return self.words.unknown_time.clone();
        }
        at.utc_text()
    }

    pub fn exclusion(&self, kind: ExclusionKind, value: &str) -> Vec<Line> {
        let (label, show) = match kind {
            ExclusionKind::Path => (&self.words.excluded_path, self.path),
            ExclusionKind::Extension => (&self.words.excluded_extension, self.name),
            ExclusionKind::Process => (&self.words.excluded_process, self.path),
        };
        vec![line(label, show(value))]
    }

    pub fn autostart(&self, entry: &AutostartEntry) -> Vec<Line> {
        let words = self.words;
        let place = match entry.kind {
            AutostartKind::RunKey => &words.run_key,
            AutostartKind::StartupFolder => &words.startup_folder,
            AutostartKind::ScheduledTask => &words.scheduled_task,
            AutostartKind::Service => &words.service,
            AutostartKind::WmiSubscription => &words.wmi_subscription,
            AutostartKind::Winlogon => &words.winlogon,
        };
        let target = entry.target.as_ref();
        vec![
            line(&words.entry, (self.name)(&entry.name)),
            line(
                &words.place,
                fill(place, &[("location", &(self.name)(&entry.location))]),
            ),
            line(&words.command, (self.command)(&entry.command)),
            line(
                &words.starts,
                target.map_or_else(|| words.unknown.clone(), |target| self.path(target)),
            ),
        ]
    }

    pub fn extension(&self, extension: &BrowserExtension) -> Vec<Line> {
        let label = match extension.source {
            ExtensionSource::Policy => &self.words.extension_policy,
            ExtensionSource::Registry => &self.words.extension_registry,
            ExtensionSource::File => &self.words.extension_file,
        };
        // The names of the browsers are the same in every language.
        let browser = format!("{:?}", extension.browser);
        vec![
            line(
                &fill(label, &[("browser", &browser)]),
                (self.name)(&extension.id),
            ),
            self.whom(&extension.scope),
        ]
    }

    pub fn proxy(&self, proxy: &ProxySetting) -> Vec<Line> {
        let words = self.words;
        let label = match proxy.kind {
            ProxyKind::Server => &words.proxy_server,
            ProxyKind::Script => &words.proxy_script,
        };
        let program = proxy.local_program.as_ref();
        vec![
            line(label, (self.command)(&proxy.value)),
            line(
                &words.served_by,
                program.map_or_else(
                    || words.served_by_nobody.clone(),
                    |program| self.path(program),
                ),
            ),
            self.whom(&proxy.scope),
        ]
    }

    /// The user is named here, where the technical details are.
    fn whom(&self, scope: &UserScope) -> Line {
        let whom = match scope {
            UserScope::Machine => self.words.whole_pc.clone(),
            UserScope::User(id) => fill(&self.words.one_user, &[("user", &(self.name)(id))]),
        };
        line(&self.words.applies_to, whom)
    }

    pub fn hosts(&self, entry: &HostsEntry) -> Vec<Line> {
        let values = [
            ("host", &*(self.name)(&entry.host)),
            ("address", &*(self.name)(&entry.address)),
        ];
        vec![line(
            &self.words.hosts,
            fill(&self.words.hosts_line, &values),
        )]
    }

    pub fn shortcut(&self, shortcut: &BrowserShortcut) -> Vec<Line> {
        let words = self.words;
        vec![
            line(&words.shortcut, self.path(&shortcut.path)),
            line(&words.shortcut_target, self.path(&shortcut.target)),
            line(&words.arguments, (self.command)(&shortcut.arguments)),
            self.whom(&shortcut.scope),
        ]
    }
}

pub(crate) fn program(finding: &Finding, key: ProcessKey) -> Option<&Program> {
    finding
        .programs
        .iter()
        .find(|program| program.process == key)
}

/// The paths by which the finding saw the file that is at `real`, through a link.
fn seen_as<'a>(
    finding: Option<&'a Finding>,
    real: &'a WinPath,
) -> impl Iterator<Item = &'a WinPath> {
    let files = finding.into_iter().flat_map(|finding| {
        let run = finding.programs.iter();
        let run = run.filter_map(|program| program.facts.as_ref());
        finding.files.iter().chain(run)
    });
    let mut told = Vec::new();
    files.filter_map(move |facts| {
        let at = facts.real_path.as_deref()?;
        let new = at == real && !told.contains(&&facts.path);
        new.then(|| {
            told.push(&facts.path);
            &facts.path
        })
    })
}

/// What the service ignores for a clue, as `entry` in its `ignore.rs` decides it; `None` when
/// that is not allowed.
pub fn scope(finding: &Finding, clue: &Clue, folder: bool) -> Option<IgnoreScope> {
    match &clue.subject {
        Subject::Autostart(entry) if !folder => return Some(IgnoreScope::Autostart(entry.clone())),
        Subject::Exclusion { kind, value } if !folder => {
            return Some(IgnoreScope::Exclusion {
                kind: *kind,
                value: value.clone(),
            });
        }
        Subject::Extension(found) if !folder => return Some(IgnoreScope::Extension(found.clone())),
        Subject::Proxy(found) if !folder => return Some(IgnoreScope::Proxy(found.clone())),
        Subject::Hosts(line) if !folder => return Some(IgnoreScope::Hosts(line.clone())),
        Subject::Shortcut(found) if !folder => return Some(IgnoreScope::Shortcut(found.clone())),
        _ => {}
    }
    let (file, sha256) = responsible_file(finding, clue)?;
    if !folder {
        return Some(IgnoreScope::File {
            path: file.clone(),
            sha256: sha256?,
        });
    }
    let parent_step = file.text.split(['\\', '/']).any(|part| part == "..");
    if clue.weight == Weight::Strong || file.lossy || parent_step {
        return None;
    }
    let (parent, _) = file.text.rsplit_once(['\\', '/'])?;
    let parent = WinPath::new(parent);
    // The root of a disk or of a share has no name.
    parent.file_name()?;
    Some(IgnoreScope::Folder(parent))
}

/// The file that answers for a clue: that of the program, or of the one that started it when the
/// clue is about how a tool of Windows is used.
fn responsible_file<'a>(
    finding: &'a Finding,
    clue: &'a Clue,
) -> Option<(&'a WinPath, Option<Sha256>)> {
    let by_starter = match clue.rule {
        RuleId::UnsignedUnusualFolder
        | RuleId::YaraMatch
        | RuleId::SystemNameImitation
        | RuleId::KnownMalware
        | RuleId::UnexaminedProgram => false,
        RuleId::AbusedWindowsTool
        | RuleId::SuspiciousPowershell
        | RuleId::DocumentSpawnsInterpreter => true,
        RuleId::AutostartUnsigned
        | RuleId::AutostartHiddenInterpreter
        | RuleId::DefenderNarrowExclusion
        | RuleId::DefenderWeakened
        | RuleId::RecurringDetection
        | RuleId::FindingsFlood
        | RuleId::OutsideExtension
        | RuleId::UnsignedProxy
        | RuleId::HostsRedirect
        | RuleId::BrowserShortcut
        | RuleId::UnreadHosts
        | RuleId::UnreadFolder => return None,
    };
    match &clue.subject {
        Subject::Process(key) => {
            let mut found = program(finding, *key)?;
            if by_starter {
                found = program(finding, found.parent?)?;
            }
            let content = found.facts.as_ref().and_then(|facts| facts.sha256);
            Some((found.image.as_ref()?, content))
        }
        Subject::File(file) if !by_starter => {
            let facts = finding.files.iter().find(|facts| facts.path == *file);
            Some((file, facts.and_then(|facts| facts.sha256)))
        }
        _ => None,
    }
}
