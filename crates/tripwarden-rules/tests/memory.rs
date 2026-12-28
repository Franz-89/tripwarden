//! What the tables of the engine take in memory when the texts of the events are long.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, Engine, Event, EventKind, ExclusionKind, FileFacts,
    ProcessKey, Sha256, Signature, Timestamp, WinPath,
};
use tripwarden_rules::{Config, Limit, Limits, RulesEngine};

/// Counts the bytes in use, so that memory does not depend on the system's allocator.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        IN_USE.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const T: i64 = 1_700_000_000_000;
const MB: usize = 1 << 20;
/// The engine is tried with tables this many times smaller, to fill them in little time.
const SMALLER: usize = 16;

fn long(index: u64, chars: usize) -> String {
    let mut text = format!(r"C:\Users\u\AppData\Local\{index}\");
    text.push_str(&"x".repeat(chars.saturating_sub(text.len())));
    text
}

fn key(index: u64) -> ProcessKey {
    ProcessKey {
        pid: 8 + index as u32 * 4,
        started: Timestamp(T + index as i64),
    }
}

fn started(index: u64, image: String, command: String) -> EventKind {
    EventKind::ProcessStarted {
        process: key(index),
        parent: None,
        image: Some(WinPath::new(image)),
        command_line: Some(command),
    }
}

fn facts(path: String) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(path),
            sha256: Some(Sha256([1; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn autostart(index: u64, command: String) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: format!("n{index}"),
            command,
            target: Some(WinPath::new(format!(r"C:\Program Files\V\{index}.exe"))),
        },
        suspects: Vec::new(),
    }
}

fn exclusion(index: u64) -> EventKind {
    EventKind::DefenderExclusion {
        change: Change::Added,
        kind: ExclusionKind::Path,
        value: long(index, 30_000),
        suspects: Vec::new(),
    }
}

fn limits() -> Limits {
    let smaller = |limit: Limit| Limit {
        records: limit.records / SMALLER,
        bytes: limit.bytes / SMALLER,
    };
    let limits = Limits::default();
    Limits {
        processes: smaller(limits.processes),
        files: smaller(limits.files),
        autostarts: smaller(limits.autostarts),
        settings: smaller(limits.settings),
        findings: smaller(limits.findings),
    }
}

/// What the engine holds after one event for each of these numbers.
fn held(count: u64, event: impl Fn(u64) -> EventKind) -> usize {
    let before = IN_USE.load(Ordering::Relaxed);
    let mut engine = RulesEngine::with_limits(Config::default(), limits());
    for index in 0..count {
        engine.observe(&Event {
            at: Timestamp(T + index as i64),
            kind: event(index),
        });
    }
    IN_USE.load(Ordering::Relaxed) - before
}

/// Bytes in use before, at the peak and after ten quiet minutes, when thousands of programs run
/// in three minutes: as a build does, with its tools and some programs that it makes itself.
fn after_a_build(programs: u64) -> [usize; 3] {
    let mut engine = RulesEngine::new(Config::default());
    let mut at = T;
    let mut send = |engine: &mut RulesEngine, after: i64, kind: EventKind| {
        at += after;
        engine.observe(&Event {
            at: Timestamp(at),
            kind,
        });
    };
    let calm = |engine: &mut RulesEngine,
                send: &mut dyn FnMut(&mut RulesEngine, i64, EventKind),
                from: u64| {
        // One program every two seconds.
        for index in from..from + 330 {
            send(
                engine,
                2_000,
                started(index, r"C:\Tools\t.exe".into(), "t.exe".into()),
            );
            send(
                engine,
                0,
                EventKind::ProcessEnded {
                    process: key(index),
                },
            );
        }
    };
    calm(&mut engine, &mut send, 0);
    let before = IN_USE.load(Ordering::Relaxed);
    let step = 180_000 / programs as i64;
    for index in 1_000..1_000 + programs {
        let image = match index % 20 {
            0 => format!(r"C:\Work\target\build\{index}\build-script.exe"),
            tool => format!(r"C:\Program Files\Toolchain\bin\tool{tool}.exe"),
        };
        send(
            &mut engine,
            step,
            started(index, image.clone(), long(index, 300)),
        );
        send(&mut engine, 0, facts(image));
        send(
            &mut engine,
            0,
            EventKind::ProcessEnded {
                process: key(index),
            },
        );
    }
    let peak = IN_USE.load(Ordering::Relaxed);
    calm(&mut engine, &mut send, 1_000_000);
    [before, peak, IN_USE.load(Ordering::Relaxed)]
}

// One test only: the allocator counts the whole program.
#[test]
fn long_texts_do_not_grow_the_tables_past_their_limits() {
    let mut over = Vec::new();
    // As much as it would be with the tables of the program.
    let mut check = |name: &str, bytes: usize, most: usize| {
        let bytes = bytes * SMALLER;
        eprintln!("{name}: {:.1} MB of {most}", bytes as f64 / MB as f64);
        if bytes > most * MB {
            over.push(format!("{name}: {} MB, more than {most}", bytes / MB));
        }
    };
    let lines = held(1_200, |i| {
        started(i, r"C:\Tools\t.exe".into(), long(i, 2_048))
    });
    check("command lines", lines, 26);
    check("files", held(60, |i| facts(long(i, 30_000))), 22);
    let commands = held(100, |i| autostart(i, long(i, 30_000)));
    check("autostart entries", commands, 22);
    // The findings and as much again for their settings, which stay while they are open.
    check("exclusions", held(100, exclusion), 36);
    let findings = held(100, |i| {
        let command = format!("powershell -w hidden -c {}", long(i, 30_000));
        autostart(i, command)
    });
    check("findings", findings, 32);
    assert!(over.is_empty(), "{over:?}");

    let [before, peak, after] = after_a_build(18_000);
    let [grown, left] = [peak - before, after.saturating_sub(before)].map(|held| held / 1_024);
    eprintln!("a build: {grown} KB more at its peak, {left} KB ten minutes later");
    assert!(grown > 10_000, "{grown} KB: not the peak this is about");
    assert!(left < 1_000, "{left} KB of {grown} are not given back");
}
