//! Why an action must not run, judged only from what the finding itself says.

use tripwarden_core::{
    Action, FileFacts, Finding, ProcessKey, Program, Sha256, Signature, Subject, WinPath,
};

/// Why a chosen action was left out of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The path was not valid text: it may name a different file.
    LossyPath,
    /// The path is not a plain absolute path, so it might lead into Windows without saying so.
    AmbiguousPath,
    /// The file is in the Windows folder.
    InWindows,
    /// The finding has no facts about this content of the file.
    UnknownFile,
    /// The signature of the file is unknown.
    UnknownSignature,
    /// The file is signed by Microsoft.
    MicrosoftSigned,
    /// The program or file was only running while something changed that nobody can attribute.
    Suspected,
    /// Windows does not survive without this process.
    CriticalProcess,
    /// A part of Windows that runs or serves the user's programs: closing it takes down much more
    /// than the program the finding is about.
    SystemComponent,
    /// The finding does not say which program the process runs, so it may be a critical one.
    UnknownProcess,
}

/// Programs that Windows does not survive without, when they run from the Windows folder.
const CRITICAL: [&str; 8] = [
    "system", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "svchost",
];

/// Other programs of Windows that are not to be closed, though it survives without them.
const COMPONENTS: [&str; 11] = [
    "explorer",
    "taskhostw",
    "userinit",
    "sihost",
    "dwm",
    "runtimebroker",
    "wmiprvse",
    "conhost",
    "fontdrvhost",
    "spoolsv",
    "ctfmon",
];

/// The reason to leave `action` out, if any. Only processes and files are protected: the other
/// actions change settings that the finding names.
pub(crate) fn refusal(finding: &Finding, action: &Action, windows: &str) -> Option<Refusal> {
    match action {
        Action::TerminateProcess(process) => terminate(finding, *process, windows),
        Action::Quarantine { path, sha256 } => quarantine(finding, path, sha256, windows),
        Action::RemoveAutostart(_) | Action::RemoveExclusion { .. } | Action::EnableDefender => {
            None
        }
    }
}

/// Whether the text names a folder on a drive that system files can be recognised by.
pub(crate) fn is_windows_folder(folder: &str) -> bool {
    let folder = folder.trim_end_matches(['\\', '/']);
    on_drive(folder) && is_plain_absolute(folder)
}

fn terminate(finding: &Finding, process: ProcessKey, windows: &str) -> Option<Refusal> {
    // 0 is the idle process and 4 is the system itself.
    if matches!(process.pid, 0 | 4) {
        return Some(Refusal::CriticalProcess);
    }
    let entries = || finding.programs.iter().filter(|p| p.process == process);
    let runs_one_of = |names: &[&str]| {
        entries()
            .flat_map(|program| {
                let real = program.facts.as_ref().and_then(|f| f.real_path.as_deref());
                program.image.iter().chain(real)
            })
            .any(|image| is_windows_program(image, names, windows))
    };
    if entries().any(|program| program.suspected) {
        Some(Refusal::Suspected)
    } else if runs_one_of(&CRITICAL) {
        Some(Refusal::CriticalProcess)
    } else if runs_one_of(&COMPONENTS) {
        Some(Refusal::SystemComponent)
    } else if entries().next().is_none() || entries().any(|program| program.image.is_none()) {
        Some(Refusal::UnknownProcess)
    } else {
        None
    }
}

/// Whether the program may be the one of Windows with one of these names. Such a name is only
/// harmless when the path clearly lies outside the Windows folder, so that a fake `lsass.exe`
/// elsewhere can still be stopped.
fn is_windows_program(image: &WinPath, names: &[&str], windows: &str) -> bool {
    let text = image.text.trim_end_matches(['\\', '/']);
    let last = text.rsplit(['\\', '/']).next().unwrap_or(text);
    // Windows ignores a drive prefix, a stream name and trailing dots and spaces here.
    let last = match last.split_once(':') {
        Some((drive, name)) if drive.len() == 1 => name,
        _ => last,
    };
    let name = last
        .split(':')
        .next()
        .unwrap_or(last)
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    names.contains(&name)
        && (image.lossy || !is_plain_absolute(&image.text) || image.starts_with_folder(windows))
}

fn quarantine(
    finding: &Finding,
    path: &WinPath,
    sha256: &Sha256,
    windows: &str,
) -> Option<Refusal> {
    if path.lossy {
        return Some(Refusal::LossyPath);
    }
    if !is_plain_absolute(&path.text) {
        return Some(Refusal::AmbiguousPath);
    }
    // The path of the action is where the file is; events may name it by another, through a link.
    let of_file = || finding.facts().filter(|facts| facts.on_disk() == path);
    if path.starts_with_folder(windows)
        || of_file().any(|facts| facts.path.starts_with_folder(windows))
    {
        return Some(Refusal::InWindows);
    }
    if only_suspected(finding, path, sha256) {
        return Some(Refusal::Suspected);
    }

    // Facts of unknown content may be about this very content, so they count against it.
    let facts = || of_file().filter(|facts| facts.sha256.is_none_or(|known| known == *sha256));
    if facts().any(|facts| facts.signature == Some(Signature::Microsoft)) {
        Some(Refusal::MicrosoftSigned)
    } else if facts().any(|facts| facts.signature.is_none()) {
        Some(Refusal::UnknownSignature)
    } else if !facts().any(|facts| facts.sha256.is_some()) {
        Some(Refusal::UnknownFile)
    } else {
        None
    }
}

/// Whether this content is tied to the finding only through programs that are merely suspected.
/// Facts about another or an unread content of the file cannot lift the suspicion; a clue can,
/// because it names the path and no content.
fn only_suspected(finding: &Finding, path: &WinPath, sha256: &Sha256) -> bool {
    let is_file = |facts: &FileFacts| facts.on_disk() == path;
    let of_file = |program: &&Program| {
        program.image.as_ref() == Some(path) || program.facts.as_ref().is_some_and(is_file)
    };
    let same = |facts: &FileFacts| is_file(facts) && facts.sha256 == Some(*sha256);
    let named =
        |file: &WinPath| file == path || finding.facts().any(|f| f.path == *file && is_file(f));
    let cited = finding.files.iter().any(same)
        || finding
            .programs
            .iter()
            .any(|program| !program.suspected && program.facts.as_ref().is_some_and(same))
        || finding.clues.iter().any(|clue| match &clue.subject {
            Subject::File(file) => named(file),
            Subject::Autostart(entry) => entry.target.as_ref().is_some_and(named),
            _ => false,
        });
    !cited
        && finding
            .programs
            .iter()
            .filter(of_file)
            .any(|program| program.suspected)
}

fn on_drive(text: &str) -> bool {
    matches!(text.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

/// Whether the path says where it leads: a drive or an ordinary network share, then names that
/// Windows takes as written. Anything else might reach the Windows folder under another spelling.
fn is_plain_absolute(text: &str) -> bool {
    let text = text.replace('/', "\\");
    let names = if on_drive(&text) {
        text.get(3..)
    } else {
        // `\\?\` and `\\.\` fail below as names; a share ending in `$` is an administrative one,
        // which reaches whole drives of this very PC.
        text.strip_prefix(r"\\").filter(|rest| {
            let mut parts = rest.split('\\');
            let share = parts.nth(1);
            share.is_some_and(|share| !share.ends_with('$')) && parts.next().is_some()
        })
    };
    names.is_some_and(|names| names.split('\\').all(is_plain_name))
}

/// Refuses `.` and `..`, the dots and spaces Windows drops, stream names and wildcards.
///
/// Short names such as `NAME~1` are accepted: `Windows` is short enough to have no such form, and
/// refusing them would let a program stay out of quarantine by calling itself `a~1.exe`.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name.contains(|c: char| c.is_control() || r#":*?"<>|"#.contains(c))
}
