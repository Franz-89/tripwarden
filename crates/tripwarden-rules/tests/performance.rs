//! Repeatable speed and memory test:
//! `cargo test --release -p tripwarden-rules --test performance -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tripwarden_core::{
    Engine, Event, EventKind, FileFacts, ProcessKey, Sha256, Signature, Timestamp, WinPath,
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
const MAX_BYTES: usize = 48 * 1024 * 1024;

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
                path: WinPath::new(image),
                sha256: Some(Sha256(hash)),
                signature: Some(signature),
                from_internet: Some(false),
                hidden: Some(false),
            },
        },
    )
}

/// Three events for the `index`-th process: start, facts, end. One process in `suspicious_every`
/// is a new unsigned program in a temporary folder that runs a hidden PowerShell.
fn process(index: u64, suspicious_every: u64, events: &mut Vec<Event>) {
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
        let command = format!("tool.exe --crate-name unit{index} --edition 2024 src/lib.rs");
        events.push(start(at, key, EXPLORER, &image, command));
        let signature = Signature::Trusted {
            signer: "Example Tools".into(),
        };
        events.push(facts(at + 1, &image, signature, index % 50));
    }
    events.push(event(at + 2, EventKind::ProcessEnded { process: key }));
}

fn run(name: &str, processes: u64, suspicious_every: u64) {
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
        peak = peak.max(without_events - before);
        for index in 0..BATCH {
            process(batch * BATCH + index, suspicious_every, &mut events);
        }
        let started = Instant::now();
        for event in &events {
            findings += engine.observe(event).len();
        }
        busy += started.elapsed();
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
    run("ordinary build", 1_000_000, 10_000);
    run("one suspicious program in ten", 1_000_000, 10);
}
