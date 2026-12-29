//! What a clue lets the user ignore.

use tripwarden_core::{
    Clue, Finding, IgnoreScope, ProcessKey, Program, RuleId, Sha256, Subject, Weight, WinPath,
};

/// What the service ignores for a clue, or for its `folder`; `None` when that is not allowed. The
/// service decides it by itself: this only says which buttons to show.
pub(crate) fn scope(finding: &Finding, clue: &Clue, folder: bool) -> Option<IgnoreScope> {
    if !folder {
        match &clue.subject {
            Subject::Autostart(entry) => return Some(IgnoreScope::Autostart(entry.clone())),
            Subject::Exclusion { kind, value } => {
                return Some(IgnoreScope::Exclusion {
                    kind: *kind,
                    value: value.clone(),
                });
            }
            Subject::Extension(found) => return Some(IgnoreScope::Extension(found.clone())),
            Subject::Proxy(found) => return Some(IgnoreScope::Proxy(found.clone())),
            Subject::Hosts(line) => return Some(IgnoreScope::Hosts(line.clone())),
            Subject::Shortcut(found) => return Some(IgnoreScope::Shortcut(found.clone())),
            _ => {}
        }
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

fn program(finding: &Finding, key: ProcessKey) -> Option<&Program> {
    let mut programs = finding.programs.iter();
    programs.find(|program| program.process == key)
}
