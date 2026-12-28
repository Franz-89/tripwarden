//! From a clue to what the user can ignore, and back. The rules engine decides by itself what
//! not to raise any more; this must agree with it, because it says which findings are closed.

use tripwarden_core::{
    AutostartEntry, Clue, ExclusionKind, Finding, IgnoreEntry, IgnoreScope, ProcessKey, RuleId,
    Sha256, Subject, Weight, WinPath,
};
use tripwarden_protocol::IgnoreTarget;
use tripwarden_rules::names_setting;
use tripwarden_store::Ignored;

/// What to ignore so as not to hear again about a clue; `None` when that is not allowed.
pub(crate) fn entry(finding: &Finding, clue: &Clue, target: IgnoreTarget) -> Option<IgnoreEntry> {
    let scope = match (&clue.subject, target) {
        (Subject::Autostart(entry), IgnoreTarget::Item) => IgnoreScope::Autostart(entry.clone()),
        (Subject::Exclusion { kind, value }, IgnoreTarget::Item) => IgnoreScope::Exclusion {
            kind: *kind,
            value: value.clone(),
        },
        (Subject::Extension(extension), IgnoreTarget::Item) => {
            IgnoreScope::Extension(extension.clone())
        }
        (Subject::Proxy(proxy), IgnoreTarget::Item) => IgnoreScope::Proxy(proxy.clone()),
        (Subject::Hosts(line), IgnoreTarget::Item) => IgnoreScope::Hosts(line.clone()),
        (Subject::Shortcut(shortcut), IgnoreTarget::Item) => {
            IgnoreScope::Shortcut(shortcut.clone())
        }
        _ => {
            let (path, sha256) = responsible_file(finding, clue)?;
            match target {
                IgnoreTarget::Item => IgnoreScope::File {
                    path: path.clone(),
                    sha256: sha256?,
                },
                IgnoreTarget::Folder if clue.weight < Weight::Strong => {
                    IgnoreScope::Folder(folder_of(path)?)
                }
                IgnoreTarget::Folder => return None,
            }
        }
    };
    Some(IgnoreEntry {
        rule: clue.rule,
        scope,
    })
}

/// Whether the user asked not to hear about anything in a finding.
pub(crate) fn covers_all(ignored: &[Ignored], finding: &Finding) -> bool {
    !finding.clues.is_empty()
        && finding.clues.iter().all(|clue| {
            ignored
                .iter()
                .any(|item| covers(&item.entry, finding, clue))
        })
}

fn covers(ignored: &IgnoreEntry, finding: &Finding, clue: &Clue) -> bool {
    if ignored.rule != clue.rule {
        return false;
    }
    match (&ignored.scope, &clue.subject) {
        (IgnoreScope::Autostart(ignored), Subject::Autostart(entry)) => same_entry(ignored, entry),
        (
            IgnoreScope::Exclusion { kind, value },
            Subject::Exclusion {
                kind: other_kind,
                value: other_value,
            },
        ) => kind == other_kind && exclusion(*kind, value) == exclusion(*kind, other_value),
        (IgnoreScope::File { path, sha256 }, _) => responsible_file(finding, clue)
            .is_some_and(|(file, content)| file == path && content == Some(*sha256)),
        (IgnoreScope::Folder(folder), _) => {
            clue.weight < Weight::Strong
                && responsible_file(finding, clue).is_some_and(|(file, _)| {
                    !has_parent_step(file) && file.starts_with_folder(&folder.text)
                })
        }
        (scope, subject) => names_setting(scope, subject),
    }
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
    let program = |key: ProcessKey| finding.programs.iter().find(|p| p.process == key);
    match &clue.subject {
        Subject::Process(key) => {
            let mut found = program(*key)?;
            if by_starter {
                found = program(found.parent?)?;
            }
            let content = found.facts.as_ref().and_then(|facts| facts.sha256);
            Some((found.image.as_ref()?, content))
        }
        Subject::File(path) if !by_starter => {
            let facts = finding.files.iter().find(|facts| facts.path == *path);
            Some((path, facts.and_then(|facts| facts.sha256)))
        }
        _ => None,
    }
}

/// The folder that holds a file, unless it is a whole disk or share.
fn folder_of(path: &WinPath) -> Option<WinPath> {
    if path.lossy || has_parent_step(path) {
        return None;
    }
    let (folder, _) = path.text.rsplit_once(['\\', '/'])?;
    let folder = WinPath::new(folder);
    // `file_name` is `None` for the root of a disk or of a share.
    folder.file_name()?;
    Some(folder)
}

fn has_parent_step(path: &WinPath) -> bool {
    path.text.split(['\\', '/']).any(|part| part == "..")
}

/// Same place and same command, ignoring case.
fn same_entry(first: &AutostartEntry, second: &AutostartEntry) -> bool {
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    first.kind == second.kind
        && same(&first.location, &second.location)
        && same(&first.name, &second.name)
        && same(&first.command, &second.command)
        && first.target == second.target
}

/// The form in which two spellings of an exclusion are equal.
fn exclusion(kind: ExclusionKind, value: &str) -> String {
    let value = value.trim().to_lowercase().replace('/', "\\");
    match kind {
        ExclusionKind::Extension => value.trim_start_matches('.').to_owned(),
        ExclusionKind::Path | ExclusionKind::Process => value.trim_end_matches('\\').to_owned(),
    }
}
