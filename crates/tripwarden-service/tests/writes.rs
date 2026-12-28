//! A program that starts again and again, for hours: how much is written on the disk.

use std::collections::HashMap;
use std::path::Path;

use tripwarden_core::{
    Event, EventKind, FileFacts, Level, ProcessKey, Sha256, Signature, Timestamp, WinPath,
};
use tripwarden_protocol::{Caller, FindingView, News, Request, Response};
use tripwarden_rules::SystemFolders;
use tripwarden_service::{Core, CoreConfig, Output, Reply};

const START: i64 = 1_800_000_000_000;
const STARTS: i64 = 3_000;
/// Two hours for all of them.
const EVERY: i64 = 2 * 3_600_000 / STARTS;
const MB: u64 = 1_048_576;

fn open(dir: &Path, now: i64) -> Core {
    let config = CoreConfig {
        dir: dir.to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    Core::open(config, Timestamp(now)).unwrap().0
}

fn key(pid: i64, started: i64) -> ProcessKey {
    ProcessKey {
        pid: u32::try_from(pid).unwrap(),
        started: Timestamp(started),
    }
}

fn started(process: ProcessKey, parent: ProcessKey, image: &str, command: String) -> EventKind {
    EventKind::ProcessStarted {
        process,
        parent: Some(parent),
        image: Some(WinPath::new(image)),
        command_line: Some(command),
    }
}

fn facts(image: &str, signature: Signature) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            path: WinPath::new(image),
            real_path: None,
            sha256: Some(Sha256([7; 32])),
            signature: Some(signature),
            from_internet: Some(false),
            hidden: Some(false),
            unexamined: None,
        },
    }
}

/// Counts every byte that reaches the files of a store: what is added to one, and all of one
/// that takes the place of another.
#[derive(Default)]
struct Written {
    sizes: HashMap<String, u64>,
    bytes: u64,
}

impl Written {
    fn look(&mut self, dir: &Path) {
        for file in std::fs::read_dir(dir).unwrap() {
            let file = file.unwrap();
            let size = file.metadata().unwrap().len();
            let name = file.file_name().into_string().unwrap();
            let before = self.sizes.insert(name, size).unwrap_or(0);
            self.bytes += size.saturating_sub(before);
        }
    }
}

fn view(core: &mut Core, id: u64, now: i64) -> FindingView {
    let request = Request::Finding { id };
    match core.handle(&request, Caller::User, Timestamp(now)).0 {
        Reply::Now(Response::Finding(view)) => *view,
        other => panic!("{other:?}"),
    }
}

/// A program that is started every 2.4 seconds and lives for one. Returns the finding about it
/// at the end, how many bytes were written and how many times it was told to have changed.
fn two_hours(
    of: impl Fn(ProcessKey, i64) -> EventKind,
    setup: Vec<EventKind>,
) -> (FindingView, u64, usize) {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), START);
    let mut written = Written::default();
    let mut told = Vec::new();
    let mut send = |core: &mut Core, at: i64, kind: Option<EventKind>| {
        let now = Timestamp(at);
        let outputs = match kind {
            Some(kind) => core.observe(&Event { at: now, kind }, now),
            None => core.tick(now),
        };
        written.look(dir.path());
        told.extend(outputs.into_iter().filter_map(|output| match output {
            Output::News(News::Finding(summary)) => Some(summary.id),
            _ => None,
        }));
    };
    for kind in setup {
        send(&mut core, START, Some(kind));
    }
    for index in 0..STARTS {
        let at = START + 1_000 + index * EVERY;
        let process = key(1_000 + index, at);
        send(&mut core, at, Some(of(process, index)));
        send(&mut core, at + 500, None);
        send(
            &mut core,
            at + 1_000,
            Some(EventKind::ProcessEnded { process }),
        );
        send(&mut core, at + 1_500, None);
    }
    let end = START + 1_000 + STARTS * EVERY;
    assert!(told.iter().all(|&id| id == told[0]), "one finding");
    let id = told[0];
    let last = key(1_000 + STARTS - 1, START + 1_000 + (STARTS - 1) * EVERY);
    assert!(core.close(Timestamp(end)));
    written.look(dir.path());
    // A normal stop loses nothing.
    let mut core = open(dir.path(), end + 1);
    let view = view(&mut core, id, end + 1);
    let named = view.finding.programs.iter();
    assert!(named.into_iter().any(|program| program.process == last));
    (view, written.bytes, told.len())
}

#[test]
fn a_program_that_keeps_starting_is_not_written_whole_every_time() {
    const TOOL: &str = r"C:\Users\user\AppData\Local\Temp\build\tool.exe";
    let explorer = key(4, START);
    // As long whatever the number, which makes each line another one.
    let command = |index| format!("tool.exe {index:04} {}", "--define name=value ".repeat(25));
    let of = |process, index| started(process, explorer, TOOL, command(index));
    let (view, bytes, told) = two_hours(of, vec![facts(TOOL, Signature::Unsigned)]);
    println!("information: {bytes} bytes, told {told} times");
    assert_eq!(view.finding.level, Level::Info);
    assert_eq!(view.finding.programs.len(), 100);
    assert!(bytes < 15 * MB, "{bytes}");
    assert!(told <= 140, "{told}");
}

#[test]
fn a_finding_to_review_that_keeps_changing_is_not_either() {
    const MAKER: &str = r"C:\Program Files\Maker\maker.exe";
    const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let maker = key(900, START);
    let setup = vec![
        facts(
            MAKER,
            Signature::Trusted {
                signer: "Example".into(),
            },
        ),
        facts(SHELL, Signature::Microsoft),
        started(maker, key(4, START), MAKER, "maker.exe".into()),
    ];
    let of = |process, index| {
        let command = format!(
            "powershell -w hidden -File job{index}.ps1 {}",
            "-Name value ".repeat(35)
        );
        started(process, maker, SHELL, command)
    };
    let (view, bytes, told) = two_hours(of, setup);
    println!("to review: {bytes} bytes, told {told} times");
    assert_eq!(view.finding.level, Level::Review);
    assert!(view.finding.programs.len() >= 100);
    assert!(bytes < 15 * MB, "{bytes}");
    assert!(told <= 140, "{told}");
}
