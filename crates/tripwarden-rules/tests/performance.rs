//! Repeatable speed and memory test:
//! `cargo test --release -p tripwarden-rules --test performance -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, Engine, Event, EventKind, FileFacts, ProcessKey, Sha256,
    Signature, Timestamp, WinPath,
};
use tripwarden_rules::{Config, RulesEngine};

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

const BATCH: u64 = 10_000;
const MIN_EVENTS_PER_SECOND: f64 = 100_000.0;
const MAX_BYTES: usize = 50 * 1024 * 1024;
/// The most one finding and the processes not yet forgotten should take.
const MAX_BYTES_FOR_COPIES: usize = 4 * 1024 * 1024;

const EXPLORER: ProcessKey = ProcessKey {
    pid: 4_000,
    started: Timestamp(1_700_000_000_000),
};

fn event(at: i64, kind: EventKind) -> Event {
    Event {
        at: Timestamp(at),
        kind,
    }
}

fn start(at: i64, key: ProcessKey, parent: ProcessKey, image: &str, command: String) -> Event {
    event(
        at,
        EventKind::ProcessStarted {
            process: key,
            parent: Some(parent),
            image: Some(WinPath::new(image)),
            command_line: Some(command),
        },
    )
}

fn facts(at: i64, image: &str, signature: Signature, content: u64) -> Event {
    let mut hash = [0; 32];
    hash[..8].copy_from_slice(&content.to_le_bytes());
    event(
        at,
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: WinPath::new(image),
                sha256: Some(Sha256(hash)),
                signature: Some(signature),
                from_internet: Some(false),
                hidden: Some(false),
                unexamined: None,
            },
        },
    )
}

/// Three events for the `index`-th process: start, facts, end. One process in `suspicious_every`
/// is a new unsigned program in a temporary folder that runs a hidden PowerShell.
fn process(index: u64, suspicious_every: u64, long: bool, events: &mut Vec<Event>) {
    let at = EXPLORER.started.0 + index as i64 * 3;
    let key = ProcessKey {
        pid: 5_000 + (index % 40_000) as u32 * 4,
        started: Timestamp(at),
    };
    if index.is_multiple_of(suspicious_every) {
        let image = format!(r"C:\Users\user\AppData\Local\Temp\job{index}\probe.exe");
        events.push(start(at, key, EXPLORER, &image, "probe.exe".into()));
        events.push(facts(at + 1, &image, Signature::Unsigned, index));
        let child = ProcessKey {
            pid: key.pid + 1,
            started: Timestamp(at + 1),
        };
        events.push(start(
            at + 1,
            child,
            key,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell -NoProfile -w hidden -File job.ps1".into(),
        ));
    } else {
        let image = format!(r"C:\Program Files\Toolchain\bin\tool{}.exe", index % 50);
        let mut command = format!("tool.exe --crate-name unit{index} --edition 2024 src/lib.rs");
        if long {
            // As long as the engine keeps one, like the command lines of a linker.
            command.push_str(&" --extern dependency".repeat(100));
        }
        events.push(start(at, key, EXPLORER, &image, command));
        let signature = Signature::Trusted {
            signer: "Example Tools".into(),
        };
        events.push(facts(at + 1, &image, signature, index % 50));
    }
    events.push(event(at + 2, EventKind::ProcessEnded { process: key }));
}

/// A harmless copy, started and ended every second under one program: all the same finding.
fn run_copies(copies: u64) {
    let mut engine = RulesEngine::new(Config::default());
    let root = ProcessKey {
        pid: 4_100,
        started: EXPLORER.started,
    };
    let image = r"C:\Users\user\AppData\Local\Temp\copy.exe";
    engine.observe(&start(
        EXPLORER.started.0,
        root,
        EXPLORER,
        r"C:\Tools\root.exe",
        "".into(),
    ));
    engine.observe(&facts(EXPLORER.started.0, image, Signature::Unsigned, 1));
    let before = IN_USE.load(Ordering::Relaxed);
    for index in 0..copies {
        let at = EXPLORER.started.0 + index as i64 * 1_000;
        let key = ProcessKey {
            pid: 5_000 + (index % 40_000) as u32 * 4,
            started: Timestamp(at),
        };
        engine.observe(&start(at, key, root, image, "copy.exe".into()));
        engine.observe(&event(at, EventKind::ProcessEnded { process: key }));
    }
    let held = IN_USE.load(Ordering::Relaxed) - before;
    println!(
        "{copies} copies in one finding: {:.1} MB held",
        held as f64 / 1_048_576.0
    );
    assert!(
        held <= MAX_BYTES_FOR_COPIES,
        "processes of dropped clues are kept"
    );
}

/// Facts that arrive for a file already started many times.
fn run_late_facts(instances: u32) {
    let mut engine = RulesEngine::new(Config::default());
    let root = ProcessKey {
        pid: 4_100,
        started: EXPLORER.started,
    };
    let at = EXPLORER.started.0;
    let image = r"C:\Users\user\AppData\Local\Temp\many.exe";
    engine.observe(&start(at, root, EXPLORER, r"C:\Tools\root.exe", "".into()));
    for index in 0..instances {
        let key = ProcessKey {
            pid: 5_000 + index * 4,
            started: Timestamp(at),
        };
        engine.observe(&start(at, key, root, image, "many.exe".into()));
    }
    let started = Instant::now();
    let findings = engine.observe(&facts(at, image, Signature::Unsigned, 1));
    let taken = started.elapsed();
    println!(
        "facts for {instances} instances: {:.3} s",
        taken.as_secs_f64()
    );
    assert_eq!(findings.len(), 1);
    assert!(taken < Duration::from_secs(1), "too slow");
}

/// Long values that all start the same unsigned file: one finding, which must not keep them all.
fn run_values_of_one_file(values: u64) {
    let mut engine = RulesEngine::new(Config::default());
    let target = r"C:\Users\user\AppData\Roaming\Net\net.exe";
    let at = EXPLORER.started.0;
    engine.observe(&facts(at, target, Signature::Unsigned, 1));
    let before = IN_USE.load(Ordering::Relaxed);
    let mut held = 0;
    let mut ids = std::collections::BTreeSet::new();
    let started = Instant::now();
    for index in 0..values {
        let entry = AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            name: format!("value{index}"),
            command: "x".repeat(7_000),
            target: Some(WinPath::new(target)),
        };
        let kind = EventKind::Autostart {
            change: Change::Added,
            entry,
            suspects: Vec::new(),
        };
        let found = engine.observe(&event(at + index as i64 * 5, kind));
        ids.extend(found.iter().map(|finding| finding.id));
        held = held.max(IN_USE.load(Ordering::Relaxed) - before);
    }
    let each = started.elapsed().as_secs_f64() * 1_000.0 / values as f64;
    println!(
        "{values} values of 7,000 characters to one file: {} finding, {:.1} MB held, {each:.2} ms \
         each",
        ids.len(),
        held as f64 / 1_048_576.0
    );
    assert!(each < 1.0, "every value reads the texts of all the others");
    assert_eq!(ids.len(), 1);
    assert!(held <= MAX_BYTES, "a finding keeps all that joined it");
}

/// Many programs in a few minutes, then ten quiet ones: how much is given back, and how long the
/// event waits that has to move what is left. The most that is moved is a little less than a
/// quarter of the largest table, all of running programs here.
fn run_peak_then_calm(running: u64) {
    let mut engine = RulesEngine::new(Config::default());
    let before = IN_USE.load(Ordering::Relaxed);
    let key = |index: u64| ProcessKey {
        pid: 5_000 + index as u32 * 4,
        started: Timestamp(EXPLORER.started.0 + index as i64),
    };
    let programs = 60_000;
    let mut at = EXPLORER.started.0;
    for index in 0..programs {
        at += 5;
        let image = format!(r"C:\Program Files\Toolchain\bin\tool{}.exe", index % 50);
        engine.observe(&start(at, key(index), EXPLORER, &image, "tool.exe".into()));
        if index < programs - running {
            engine.observe(&event(
                at,
                EventKind::ProcessEnded {
                    process: key(index),
                },
            ));
        }
    }
    let peak = IN_USE.load(Ordering::Relaxed) - before;
    let mut longest = Duration::ZERO;
    for index in programs..programs + 1_200 {
        at += 1_000;
        let next = start(at, key(index), EXPLORER, r"C:\Tools\t.exe", String::new());
        let started = Instant::now();
        engine.observe(&next);
        longest = longest.max(started.elapsed());
        engine.observe(&event(
            at,
            EventKind::ProcessEnded {
                process: key(index),
            },
        ));
    }
    let left = IN_USE.load(Ordering::Relaxed) - before;
    println!(
        "{programs} programs, {running} still running: {:.1} MB at the end, {:.1} MB after a \
         calm, longest event {:.2} ms",
        peak as f64 / 1_048_576.0,
        left as f64 / 1_048_576.0,
        longest.as_secs_f64() * 1_000.0
    );
    assert!(longest < Duration::from_millis(100), "too long a pause");
}

fn run(name: &str, processes: u64, suspicious_every: u64, long: bool) {
    let before = IN_USE.load(Ordering::Relaxed);
    let mut engine = RulesEngine::new(Config::default());
    engine.observe(&event(
        EXPLORER.started.0,
        EventKind::ProcessStarted {
            process: EXPLORER,
            parent: None,
            image: Some(WinPath::new(r"C:\Windows\explorer.exe")),
            command_line: None,
        },
    ));
    let mut busy = Duration::ZERO;
    let (mut total, mut findings, mut peak) = (0, 0, 0);
    let mut events = Vec::new();
    for batch in 0..processes / BATCH {
        events.clear();
        events.shrink_to_fit();
        let without_events = IN_USE.load(Ordering::Relaxed);
        for index in 0..BATCH {
            process(batch * BATCH + index, suspicious_every, long, &mut events);
        }
        let of_events = IN_USE.load(Ordering::Relaxed) - without_events;
        // The tables are emptied every some thousand events: the peak is between two batches.
        for some in events.chunks(1_000) {
            let started = Instant::now();
            for event in some {
                findings += engine.observe(event).len();
            }
            busy += started.elapsed();
            peak = peak.max(IN_USE.load(Ordering::Relaxed) - of_events - before);
        }
        total += events.len();
    }
    let speed = total as f64 / busy.as_secs_f64();
    println!(
        "{name}: {total} events, {findings} findings returned, {speed:.0} events/s, \
         peak {:.1} MB",
        peak as f64 / 1_048_576.0
    );
    assert!(findings > 0);
    assert!(speed >= MIN_EVENTS_PER_SECOND, "{name}: too slow");
    assert!(peak <= MAX_BYTES, "{name}: too much memory");
}

#[test]
#[ignore = "speed test: run it in release mode"]
fn speed_and_memory_stay_within_limits() {
    run("ordinary build", 1_000_000, 10_000, false);
    run("one suspicious program in ten", 1_000_000, 10, false);
    run("long command lines", 300_000, 10_000, true);
    run_copies(100_000);
    run_late_facts(10_000);
    run_values_of_one_file(5_000);
    run_peak_then_calm(0);
    run_peak_then_calm(12_000);
}
