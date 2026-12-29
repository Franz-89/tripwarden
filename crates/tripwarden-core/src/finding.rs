//! Rule identifiers, clue weights, findings, and the rules engine trait.

use serde::{Deserialize, Serialize};

use crate::action::Action;
use crate::event::{AutostartEntry, Change, Event, ExclusionKind, ProcessKey, Timestamp, WinPath};
use crate::file::{FileFacts, Unexamined};
use crate::places::{BrowserExtension, BrowserShortcut, HostsEntry, ProxySetting};

/// Strength of a single detection clue (`Weak < Medium < Strong`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    Weak,
    Medium,
    Strong,
}

/// Risk level of a finding, ordered `Info < Review < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Review,
    High,
}

/// Stable kebab-case identifier for each detection rule in Tripwarden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleId {
    DefenderWeakened,
    DefenderNarrowExclusion,
    KnownMalware,
    SystemNameImitation,
    DocumentSpawnsInterpreter,
    AutostartHiddenInterpreter,
    AbusedWindowsTool,
    AutostartUnsigned,
    SuspiciousPowershell,
    YaraMatch,
    UnsignedUnusualFolder,
    RecurringDetection,
    /// Raised by the service and not by the rules: findings lose their place to too many others.
    FindingsFlood,
    UnexaminedProgram,
    OutsideExtension,
    UnsignedProxy,
    HostsRedirect,
    BrowserShortcut,
    /// The `hosts` file could not be read.
    UnreadHosts,
    /// A folder that says what starts could not be read whole.
    UnreadFolder,
}

/// Tagged entity that a [`Clue`] concerns.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Subject {
    Process(ProcessKey),
    File(WinPath),
    Exclusion {
        kind: ExclusionKind,
        value: String,
    },
    Autostart(AutostartEntry),
    Defender,
    Extension(BrowserExtension),
    Proxy(ProxySetting),
    Hosts(HostsEntry),
    Shortcut(BrowserShortcut),
    /// The `hosts` file as a whole, when it could not be read, and why.
    HostsUnread(Unexamined),
    /// A folder that was not read whole, and why.
    FolderUnread {
        location: WinPath,
        reason: Unexamined,
    },
    /// Tripwarden itself, when something is done against it.
    Tripwarden,
}

/// One rule firing produced from an observed event; `detail` is the name given by the source
/// (Defender threat, hash-list family or YARA rule), `None` when the source gives no name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Clue {
    pub rule: RuleId,
    pub weight: Weight,
    pub at: Timestamp,
    pub subject: Subject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Set for what stays configured: exclusions, autostart entries, extensions, proxies,
    /// lines of the `hosts` file, shortcuts.
    /// `None` for every other clue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
}

/// A process named by a clue, so that a finding can be explained without the event log; every
/// `None` field means that fact is unknown.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Program {
    pub process: ProcessKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<WinPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Characters of the whole command line that `command_line` does not have, because it was too
    /// long to keep: what is left are its beginning and its end, with spaces counted once. Absent
    /// when it is zero. The text cannot say it: whoever starts a program writes all of it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub command_omitted: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<FileFacts>,
    /// `true` when the program was only running at the time of a change nobody can attribute.
    #[serde(default)]
    pub suspected: bool,
}

fn is_zero(number: &u32) -> bool {
    *number == 0
}

/// Correlated clues and proposed remediation actions; updated findings reuse the same `id`.
/// `programs` holds every process named by a clue (empty when none is) and empty `actions` means
/// nothing is proposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: u64,
    pub level: Level,
    pub clues: Vec<Clue>,
    #[serde(default)]
    pub programs: Vec<Program>,
    /// Facts on files named by a clue that did not run, such as autostart targets.
    #[serde(default)]
    pub files: Vec<FileFacts>,
    pub actions: Vec<Action>,
    /// The files, among those the actions end, move away or stop from starting, that serve a
    /// proxy setting of Windows in use, whether or not it gave a clue. Read it with
    /// [`breaks_proxy`](Self::breaks_proxy).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_programs: Vec<WinPath>,
    /// Ids of earlier findings merged into this one; they get no further updates.
    #[serde(default)]
    pub supersedes: Vec<u64>,
}

impl Finding {
    /// What is known of the files that the finding names, whether they ran or not.
    pub fn facts(&self) -> impl Iterator<Item = &FileFacts> {
        let run = self.programs.iter().filter_map(|run| run.facts.as_ref());
        self.files.iter().chain(run)
    }

    /// The file whose program an action ends, moves away or stops from starting, when there is
    /// one and it is known. For a file behind a link, a quarantine says where it is and the other
    /// actions the path it was seen by.
    pub fn program_of<'a>(&'a self, action: &'a Action) -> Option<&'a WinPath> {
        match action {
            Action::TerminateProcess(process) => self
                .programs
                .iter()
                .find(|program| program.process == *process)?
                .image
                .as_ref(),
            Action::Quarantine { path, .. } => Some(path),
            Action::RemoveAutostart(entry) => entry.target.as_ref(),
            Action::RemoveExclusion { .. } | Action::EnableDefender => None,
        }
    }

    /// Why the file of a quarantine cannot be read now, when the action goes by what was read of
    /// it before.
    pub fn unreadable_now(&self, action: &Action) -> Option<Unexamined> {
        let Action::Quarantine { path, sha256 } = action else {
            return None;
        };
        self.facts()
            .filter(|facts| facts.on_disk() == path && facts.sha256.as_ref() == Some(sha256))
            .find_map(FileFacts::unreadable_now)
    }

    /// Whether carrying out the action leaves the browser with a proxy nobody serves, so that it
    /// no longer reaches the internet until the setting is removed by hand. Removing an autostart
    /// entry does so only from the next start of Windows.
    pub fn breaks_proxy(&self, action: &Action) -> bool {
        self.program_of(action)
            .is_some_and(|file| self.proxy_programs.contains(file))
    }
}

/// Stateful rules and correlation engine; returns new or updated findings (same `id` on update).
pub trait Engine {
    fn observe(&mut self, event: &Event) -> Vec<Finding>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::AutostartKind;

    #[test]
    fn a_quarantine_is_unreadable_only_by_the_facts_it_goes_by() {
        use crate::file::{Sha256, Signature};
        let facts = |path: &str, content, unexamined| FileFacts {
            path: WinPath::new(path),
            real_path: None,
            sha256: Some(Sha256([content; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined,
        };
        let held = Some(Unexamined::Held);
        let (here, there) = (r"C:\a\x.exe", r"C:\b\x.exe");
        let finding = Finding {
            id: 1,
            level: Level::High,
            clues: Vec::new(),
            programs: Vec::new(),
            files: vec![
                facts(here, 1, None),
                facts(here, 2, held),
                facts(there, 1, held),
            ],
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        };
        for (path, content, why) in [(here, 1, None), (here, 2, held), (there, 1, held)] {
            let action = Action::Quarantine {
                path: WinPath::new(path),
                sha256: Sha256([content; 32]),
            };
            assert_eq!(finding.unreadable_now(&action), why, "{path} {content}");
        }
        assert_eq!(finding.unreadable_now(&Action::EnableDefender), None);
    }

    #[test]
    fn levels_are_ordered_and_rule_ids_use_kebab_case() {
        assert!(Level::Info < Level::Review && Level::Review < Level::High);
        let cases = [
            (RuleId::DefenderWeakened, "\"defender-weakened\""),
            (
                RuleId::DefenderNarrowExclusion,
                "\"defender-narrow-exclusion\"",
            ),
            (RuleId::KnownMalware, "\"known-malware\""),
            (RuleId::SystemNameImitation, "\"system-name-imitation\""),
            (
                RuleId::DocumentSpawnsInterpreter,
                "\"document-spawns-interpreter\"",
            ),
            (
                RuleId::AutostartHiddenInterpreter,
                "\"autostart-hidden-interpreter\"",
            ),
            (RuleId::AbusedWindowsTool, "\"abused-windows-tool\""),
            (RuleId::AutostartUnsigned, "\"autostart-unsigned\""),
            (RuleId::SuspiciousPowershell, "\"suspicious-powershell\""),
            (RuleId::YaraMatch, "\"yara-match\""),
            (RuleId::UnexaminedProgram, "\"unexamined-program\""),
            (RuleId::UnsignedUnusualFolder, "\"unsigned-unusual-folder\""),
            (RuleId::RecurringDetection, "\"recurring-detection\""),
            (RuleId::OutsideExtension, "\"outside-extension\""),
            (RuleId::UnsignedProxy, "\"unsigned-proxy\""),
            (RuleId::HostsRedirect, "\"hosts-redirect\""),
            (RuleId::BrowserShortcut, "\"browser-shortcut\""),
            (RuleId::UnreadHosts, "\"unread-hosts\""),
            (RuleId::UnreadFolder, "\"unread-folder\""),
            (RuleId::FindingsFlood, "\"findings-flood\""),
        ];
        for (rule, json) in cases {
            assert_eq!(serde_json::to_string(&rule).unwrap(), json);
            assert_eq!(serde_json::from_str::<RuleId>(json).unwrap(), rule);
        }
    }

    #[test]
    fn a_program_says_what_its_line_lacks_only_when_it_lacks_something() {
        let old = r#"{"process":{"pid":9,"started":1},"command_line":"a","suspected":false}"#;
        let mut program: Program = serde_json::from_str(old).unwrap();
        assert_eq!(program.command_omitted, 0);
        assert_eq!(serde_json::to_string(&program).unwrap(), old);
        program.command_omitted = 7;
        let new = serde_json::to_string(&program).unwrap();
        assert_eq!(serde_json::from_str::<Program>(&new).unwrap(), program);
    }

    #[test]
    fn subject_variants_round_trip() {
        let subjects = [
            Subject::Process(ProcessKey {
                pid: 9,
                started: Timestamp(1_700_000_000_000),
            }),
            Subject::File(WinPath::new(r"C:\Users\user\a.exe")),
            Subject::Exclusion {
                kind: ExclusionKind::Path,
                value: r"C:\".into(),
            },
            Subject::Autostart(AutostartEntry {
                kind: AutostartKind::Service,
                location: r"HKLM\Services\Demo".into(),
                name: "Demo".into(),
                command: r"C:\Users\user\a.exe".into(),
                target: None,
            }),
            Subject::Defender,
            Subject::FolderUnread {
                location: WinPath::new(r"C:\Users\user\Desktop"),
                reason: Unexamined::TooLarge,
            },
            Subject::Tripwarden,
        ];
        for subject in subjects {
            let back: Subject =
                serde_json::from_str(&serde_json::to_string(&subject).unwrap()).unwrap();
            assert_eq!(back, subject);
        }
    }
}
