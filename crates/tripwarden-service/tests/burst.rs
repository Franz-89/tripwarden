//! Many events at once, with a real store. The speed is measured with:
//!
//! ```text
//! cargo test --release -p tripwarden-service --test burst -- --ignored --nocapture --test-threads 1
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, Event, EventKind, FileFacts, ProcessKey, Sha256,
    Signature, Timestamp, WinPath,
};
use tripwarden_protocol::{Caller, Request, Response, Setting};
use tripwarden_rules::SystemFolders;
use tripwarden_service::{Core, CoreConfig, Job, Output, Reply};
use tripwarden_store::MAX_FINDINGS;

/// Counts the bytes in use, so that memory does not depend on the system's allocator.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);
/// The tests count the same bytes: one at a time.
static ONE: Mutex<()> = Mutex::new(());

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

const START: i64 = 1_800_000_000_000;
const MB: f64 = 1_048_576.0;
const BATCH: u64 = 1_000;

fn key(pid: u64, started: i64) -> ProcessKey {
    ProcessKey {
        pid: u32::try_from(pid).unwrap(),
        started: Timestamp(started),
    }
}

fn event(at: i64, kind: EventKind) -> Event {
    Event {
        at: Timestamp(at),
        kind,
    }
}

fn start(at: i64, process: ProcessKey, parent: ProcessKey, image: &str, command: &str) -> Event {
    event(
        at,
        EventKind::ProcessStarted {
            process,
            parent: Some(parent),
            image: Some(WinPath::new(image)),
            command_line: Some(command.into()),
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

/// The life of one program, three milliseconds after the one before. One in `suspicious_every`
/// is unsigned, new, and starts a PowerShell without a window: a finding saved several times.
fn program(index: u64, suspicious_every: u64, events: &mut Vec<Event>) {
    let at = START + i64::try_from(index).unwrap() * 3;
    let explorer = key(4_000, START);
    let process = key(5_000 + index % 40_000 * 4, at);
    if index.is_multiple_of(suspicious_every) {
        let image = format!(r"C:\Users\user\AppData\Local\Temp\job{index}\probe.exe");
        events.push(start(at, process, explorer, &image, "probe.exe"));
        events.push(facts(at + 1, &image, Signature::Unsigned, index));
        let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let child = key(5_001 + index % 40_000 * 4, at + 1);
        let command = "powershell -NoProfile -w hidden -File job.ps1";
        events.push(start(at + 1, child, process, shell, command));
    } else {
        let tool = index % 50;
        let image = format!(r"C:\Program Files\Toolchain\bin\tool{tool}.exe");
        let command = format!("tool.exe --crate-name unit{index} --edition 2024 src/lib.rs");
        events.push(start(at, process, explorer, &image, &command));
        let signer = "Example Tools".into();
        events.push(facts(at + 1, &image, Signature::Trusted { signer }, tool));
    }
    events.push(event(at + 2, EventKind::ProcessEnded { process }));
}

/// A program that starts itself again and again: the same finding changes every time.
fn copy(index: u64, events: &mut Vec<Event>) {
    let at = START + i64::try_from(index).unwrap() * 3;
    let image = r"C:\Users\user\AppData\Local\Temp\copy.exe";
    if index == 0 {
        events.push(facts(at, image, Signature::Unsigned, 1));
    }
    let process = key(5_000 + index % 40_000 * 4, at);
    events.push(start(at, process, key(4_100, START), image, "copy.exe"));
    events.push(event(at + 1, EventKind::ProcessEnded { process }));
}

struct Measured {
    events: usize,
    news: usize,
    busy: Duration,
    /// Whether everything could be saved.
    saved: bool,
    /// The longest time for a thousand programs, and for one call of `tick`.
    slowest: Duration,
    slowest_tick: Duration,
    peak: usize,
}

/// Asks to run the actions of a finding of its own, and returns the job that nobody runs.
fn begin_an_action(core: &mut Core) -> Job {
    let now = Timestamp(START);
    let mut events = Vec::new();
    program(0, 1, &mut events);
    for event in &events {
        core.observe(event, now);
    }
    core.tick(now);
    let mut ask = |request| core.handle(&request, Caller::Administrator, now);
    ask(Request::ChangeSetting(Setting::ObserveOnly(false)));
    let (Reply::Now(Response::Finding(view)), _) = ask(Request::Finding { id: 1 }) else {
        panic!("no finding");
    };
    let (reply, outputs) = ask(Request::RunActions {
        finding: 1,
        revision: view.revision,
        actions: vec![0],
    });
    assert!(matches!(reply, Reply::Later(_)));
    let mut jobs = outputs.into_iter().filter_map(|output| match output {
        Output::Job(job) => Some(job),
        _ => None,
    });
    jobs.next().unwrap()
}

/// Gives the events of `programs` programs to a core with a real store, with a `tick` for every
/// second of their time; `acting` when an action is under way from the first to the last.
fn feed(programs: u64, acting: bool, one: impl Fn(u64, &mut Vec<Event>)) -> Measured {
    let dir = tempfile::tempdir().unwrap();
    let before = IN_USE.load(Ordering::Relaxed);
    let config = CoreConfig {
        dir: dir.path().to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    let (mut core, _) = Core::open(config, Timestamp(START)).unwrap();
    let mut measured = Measured {
        events: 0,
        news: 0,
        busy: Duration::ZERO,
        saved: false,
        slowest: Duration::ZERO,
        slowest_tick: Duration::ZERO,
        peak: 0,
    };
    let job = acting.then(|| begin_an_action(&mut core));
    let mut events = Vec::new();
    let mut ticked = START;
    for batch in 0..programs / BATCH {
        events.clear();
        events.shrink_to_fit();
        let held = IN_USE.load(Ordering::Relaxed).saturating_sub(before);
        measured.peak = measured.peak.max(held);
        for index in 0..BATCH {
            one(batch * BATCH + index, &mut events);
        }
        let started = Instant::now();
        for event in &events {
            let outputs = core.observe(event, event.at);
            let news = outputs.iter().filter(|out| matches!(out, Output::News(_)));
            measured.news += news.count();
            if event.at.0 >= ticked + 1_000 {
                ticked = event.at.0;
                let started = Instant::now();
                core.tick(event.at);
                measured.slowest_tick = measured.slowest_tick.max(started.elapsed());
            }
        }
        let taken = started.elapsed();
        measured.busy += taken;
        measured.slowest = measured.slowest.max(taken);
        measured.events += events.len();
    }
    if let Some(job) = job {
        let outputs = core.job_lost(job.number(), Timestamp(ticked));
        assert!(matches!(outputs[0], Output::Answer { .. }));
    }
    measured.saved = core.close(Timestamp(ticked));
    measured
}

fn report(name: &str, measured: &Measured) {
    let Measured {
        events, news, busy, ..
    } = measured;
    println!(
        "{name}: {events} events, {news} news, {:.0} events/s, slowest thousand programs \
         {:?}, slowest tick {:?}, peak {:.1} MB",
        *events as f64 / busy.as_secs_f64(),
        measured.slowest,
        measured.slowest_tick,
        measured.peak as f64 / MB,
    );
}

#[test]
fn a_burst_of_events_takes_a_limited_amount_of_memory() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let measured = feed(34_000, false, |index, events| program(index, 20, events));
    report("burst", &measured);
    assert!(measured.events >= 100_000);
    assert!(measured.saved);
    assert!(measured.news > 1_000);
    assert!(measured.peak < 40 << 20, "{} bytes", measured.peak);
}

#[test]
#[ignore = "measurement: run it in release mode"]
fn speed_with_a_real_store() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    for (name, programs, every) in [
        (
            "ordinary use, one suspicious program in 1,000",
            300_000,
            1_000,
        ),
        ("one suspicious program in 20", 38_000, 20),
        ("the same, until no more findings can be saved", 300_000, 20),
    ] {
        for (when, acting) in [("", false), (" (an action under way)", true)] {
            let measured = feed(programs, acting, |index, events| {
                program(index, every, events);
            });
            report(&format!("{name}{when}"), &measured);
        }
    }
    for (when, acting) in [("", false), (" (an action under way)", true)] {
        let measured = feed(20_000, acting, copy);
        report(
            &format!("one finding that changes at every program{when}"),
            &measured,
        );
    }
}

#[test]
#[ignore = "measurement: run it in release mode"]
fn memory_with_a_full_store() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let before = IN_USE.load(Ordering::Relaxed);
    let held = || IN_USE.load(Ordering::Relaxed).saturating_sub(before) as f64 / MB;
    let config = CoreConfig {
        dir: dir.path().to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    let (mut core, _) = Core::open(config.clone(), Timestamp(START)).unwrap();
    for number in 0..MAX_FINDINGS {
        let at = START + i64::try_from(number).unwrap() * 1_000;
        let target = format!(r"C:\Users\user\AppData\Roaming\Demo{number}\demo.exe");
        let entry = AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            name: format!("Demo{number}"),
            command: format!("\"{target}\" --start"),
            target: Some(WinPath::new(target.clone())),
        };
        let content = u64::try_from(number).unwrap();
        for event in [
            facts(at, &target, Signature::Unsigned, content),
            event(
                at,
                EventKind::Autostart {
                    change: Change::Added,
                    entry,
                    suspects: Vec::new(),
                },
            ),
        ] {
            core.observe(&event, event.at);
        }
        core.tick(Timestamp(at));
    }
    core.inventory_read();
    println!("{MAX_FINDINGS} findings of this run: {:.1} MB", held());
    let now = Timestamp(START + 3_000_000);
    assert!(core.close(now));
    let started = Instant::now();
    let (core, _) = Core::open(config, now).unwrap();
    println!("opened again in {:?}: {:.1} MB", started.elapsed(), held());
    drop(core);
}
