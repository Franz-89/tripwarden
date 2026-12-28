//! How long a finding is once written as JSON, counted without writing it. Never less than the
//! truth: names and punctuation are counted generously.

use tripwarden_core::{
    Action, AutostartEntry, Clue, FileFacts, Finding, Program, Signature, Subject, UserScope,
    WinPath,
};

/// More than any item takes besides its text.
const ITEM: usize = 300;
/// An id with its comma.
const ID: usize = 21;

#[cfg(test)]
pub(crate) fn finding(finding: &Finding) -> usize {
    without_clues_and_actions(finding)
        + finding.clues.iter().map(clue).sum::<usize>()
        + finding.actions.iter().map(action).sum::<usize>()
}

pub(crate) fn ids(count: usize) -> usize {
    count * ID
}

pub(crate) fn without_clues_and_actions(finding: &Finding) -> usize {
    let Finding {
        id: _,
        level: _,
        clues: _,
        programs,
        files,
        actions: _,
        proxy_programs,
        supersedes,
    } = finding;
    ITEM + programs.iter().map(program).sum::<usize>()
        + files.iter().map(file).sum::<usize>()
        + proxy_programs
            .iter()
            .map(|file| ITEM + text(&file.text))
            .sum::<usize>()
        + ids(supersedes.len())
}

pub(crate) fn clue(clue: &Clue) -> usize {
    let subject = match &clue.subject {
        Subject::Process(_) | Subject::Defender | Subject::HostsUnread(_) | Subject::Tripwarden => {
            0
        }
        Subject::File(path) | Subject::FolderUnread { location: path, .. } => text(&path.text),
        Subject::Exclusion { value, .. } => text(value),
        Subject::Autostart(entry) => autostart(entry),
        Subject::Extension(extension) => {
            text(&extension.id)
                + extension.update_url.as_deref().map_or(0, text)
                + user(&extension.scope)
        }
        Subject::Proxy(proxy) => {
            text(&proxy.value) + path(proxy.local_program.as_ref()) + user(&proxy.scope)
        }
        Subject::Hosts(entry) => text(&entry.address) + text(&entry.host),
        Subject::Shortcut(shortcut) => {
            text(&shortcut.path.text)
                + text(&shortcut.target.text)
                + text(&shortcut.arguments)
                + user(&shortcut.scope)
        }
    };
    ITEM + subject + clue.detail.as_deref().map_or(0, text)
}

fn user(scope: &UserScope) -> usize {
    match scope {
        UserScope::Machine => 0,
        UserScope::User(id) => text(id),
    }
}

pub(crate) fn program(program: &Program) -> usize {
    ITEM + path(program.image.as_ref())
        + program.command_line.as_deref().map_or(0, text)
        + program.facts.as_ref().map_or(0, file)
}

pub(crate) fn file(facts: &FileFacts) -> usize {
    let signer = match &facts.signature {
        Some(Signature::Trusted { signer }) => text(signer),
        _ => 0,
    };
    let real = facts.real_path.as_ref();
    ITEM + text(&facts.path.text) + real.map_or(0, |real| ITEM + text(&real.text)) + signer
}

pub(crate) fn action(action: &Action) -> usize {
    ITEM + match action {
        Action::TerminateProcess(_) | Action::EnableDefender => 0,
        Action::Quarantine { path, .. } => text(&path.text),
        Action::RemoveAutostart(entry) => autostart(entry),
        Action::RemoveExclusion { value, .. } => text(value),
    }
}

fn autostart(entry: &AutostartEntry) -> usize {
    text(&entry.location) + text(&entry.name) + text(&entry.command) + path(entry.target.as_ref())
}

fn path(path: Option<&WinPath>) -> usize {
    path.map_or(0, |path| text(&path.text))
}

fn text(text: &str) -> usize {
    let written = |byte| match byte {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
        0..0x20 => 6,
        _ => 1,
    };
    text.bytes().map(written).sum()
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{
        AutostartKind, Change, ExclusionKind, Level, ProcessKey, RuleId, Sha256, Timestamp, Weight,
    };

    use super::*;

    #[test]
    fn the_count_is_never_below_the_truth_nor_far_above_it() {
        let every_byte: String = (0..=0x7f).map(char::from).collect();
        for sample in ["", "plain", "\u{1}", "è€😀\u{2028}\u{7f}", &every_byte] {
            for times in [1, 1_000] {
                let long = sample.repeat(times);
                let path = WinPath {
                    text: long.clone(),
                    lossy: true,
                };
                let process = ProcessKey {
                    pid: u32::MAX,
                    started: Timestamp(i64::MIN),
                };
                let entry = AutostartEntry {
                    kind: AutostartKind::WmiSubscription,
                    location: long.clone(),
                    name: long.clone(),
                    command: long.clone(),
                    target: Some(path.clone()),
                };
                let facts = FileFacts {
                    real_path: Some(Box::new(path.clone())),
                    path: path.clone(),
                    sha256: Some(Sha256([255; 32])),
                    signature: Some(Signature::Trusted {
                        signer: long.clone(),
                    }),
                    from_internet: Some(false),
                    hidden: Some(false),
                    unexamined: Some(tripwarden_core::Unexamined::Unreadable),
                };
                let kind = ExclusionKind::Extension;
                let subjects = [
                    Subject::Process(process),
                    Subject::File(path.clone()),
                    Subject::Exclusion {
                        kind,
                        value: long.clone(),
                    },
                    Subject::Autostart(entry.clone()),
                    Subject::Defender,
                ];
                let clues = subjects.map(|subject| Clue {
                    rule: RuleId::DocumentSpawnsInterpreter,
                    weight: Weight::Medium,
                    at: Timestamp(i64::MIN),
                    subject,
                    detail: Some(long.clone()),
                    change: Some(Change::Present),
                });
                let program = Program {
                    command_omitted: u32::MAX,
                    process,
                    parent: Some(process),
                    image: Some(path.clone()),
                    command_line: Some(long.clone()),
                    facts: Some(facts.clone()),
                    suspected: false,
                };
                let finding = Finding {
                    id: u64::MAX,
                    level: Level::Review,
                    clues: clues.to_vec(),
                    programs: vec![program],
                    files: vec![facts],
                    actions: vec![
                        Action::TerminateProcess(process),
                        Action::Quarantine {
                            path,
                            sha256: Sha256([255; 32]),
                        },
                        Action::RemoveAutostart(entry),
                        Action::RemoveExclusion {
                            kind,
                            value: long.clone(),
                        },
                        Action::EnableDefender,
                    ],
                    proxy_programs: vec![WinPath::new(long.clone()); 3],
                    supersedes: vec![u64::MAX; 1_000],
                };
                let truth = serde_json::to_vec(&finding).unwrap().len();
                let counted = super::finding(&finding);
                assert!(counted >= truth, "{counted} for {truth}");
                assert!(counted <= truth + 20 * ITEM, "{counted} for {truth}");
            }
        }
    }
}
