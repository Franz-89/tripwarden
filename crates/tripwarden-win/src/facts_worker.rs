//! File facts for started programs and autostart targets, computed on a background thread and
//! resent hourly.

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::mpsc::Receiver;
#[cfg(windows)]
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use tripwarden_core::FileFacts;
#[cfg(windows)]
use tripwarden_core::{Event, EventKind};
#[cfg(windows)]
use windows_sys::Win32::Foundation::FILETIME;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetThreadTimes, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
    THREAD_MODE_BACKGROUND_END,
};

#[cfg(windows)]
use crate::collector::{Outbox, event_path, now_timestamp};
#[cfg(windows)]
use crate::file_facts::{file_facts, file_stamp, to_file_facts};
#[cfg(windows)]
use crate::winpath::{is_local, literal};

/// Most files remembered as already examined; beyond it the memory starts over.
const CACHE_CAPACITY: usize = 4096;
/// Facts of a program that starts are sent again after this long.
const RESEND_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long a stopping worker still works on what is queued.
#[cfg(windows)]
const CLOSE_LIMIT: Duration = Duration::from_secs(3);

/// A file to examine.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FactsJob {
    /// The image of a program that started.
    Started(String),
    /// The target of an autostart, or a program already running at the start: done when no
    /// started program is waiting, or one time in eight, and sent even if just sent.
    Background(String),
}

/// What tells a file apart from what it was. Any program can set the size and the time of
/// modification back; the identity of the file and its time of change it cannot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// Volume and file identifier; `None` where the file system has none.
    pub id: Option<(u64, [u8; 16])>,
    /// When the file or its attributes last changed.
    pub changed: Option<i64>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Lookup {
    /// Never sent, or changed since: compute the facts.
    Examine,
    /// Sent recently.
    Fresh,
    /// Unchanged, but due again.
    Resend(FileFacts),
}

struct Sent {
    stamp: FileStamp,
    facts: FileFacts,
    at: Instant,
}

/// The facts last sent for each file, by lowercase path.
#[derive(Default)]
pub(crate) struct FactsCache {
    files: HashMap<String, Sent>,
}

impl FactsCache {
    /// What to do for a file that now has `stamp` (`None`: unknown). With `always` the facts
    /// are sent even when they just were.
    pub(crate) fn lookup(
        &self,
        key: &str,
        stamp: Option<FileStamp>,
        now: Instant,
        always: bool,
    ) -> Lookup {
        match self.files.get(key) {
            Some(sent) if stamp == Some(sent.stamp) => {
                if !always && now.saturating_duration_since(sent.at) < RESEND_AFTER {
                    Lookup::Fresh
                } else {
                    Lookup::Resend(sent.facts.clone())
                }
            }
            _ => Lookup::Examine,
        }
    }

    /// Remembers facts that have been queued for the caller.
    pub(crate) fn sent(&mut self, key: String, stamp: FileStamp, facts: FileFacts, now: Instant) {
        if self.files.len() >= CACHE_CAPACITY && !self.files.contains_key(&key) {
            self.files.clear();
        }
        let sent = Sent {
            stamp,
            facts,
            at: now,
        };
        self.files.insert(key, sent);
    }
}

/// Most started programs and autostart targets waiting.
const MAX_STARTED: usize = 1024;
const MAX_AUTOSTART: usize = 4096;
/// While both wait, one job in this many is an autostart target.
const AUTOSTART_EVERY: u32 = 8;

/// The share of a core the worker takes at most: [`BUDGET`] in each [`WINDOW`].
const WINDOW: Duration = Duration::from_secs(2);
const BUDGET: Duration = Duration::from_millis(500);
const SHARE: u32 = 4;

/// Keeps the worker to its share of a core.
#[derive(Default)]
struct Pace {
    /// When the current window began and the CPU time used until then.
    window: Option<(Instant, Duration)>,
}

impl Pace {
    /// How long to leave the next job waiting at `now`, with `cpu` used by the worker so far.
    /// A job longer than the budget is paid for with a longer pause.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn pause(&mut self, now: Instant, cpu: Duration) -> Duration {
        let (start, before) = *self.window.get_or_insert((now, cpu));
        let used = cpu.saturating_sub(before);
        let elapsed = now.saturating_duration_since(start);
        if used >= BUDGET {
            let pause = (used * SHARE).saturating_sub(elapsed);
            if !pause.is_zero() {
                return pause;
            }
        }
        if used >= BUDGET || elapsed >= WINDOW {
            self.window = Some((now, cpu));
        }
        Duration::ZERO
    }
}

/// The paths of one kind waiting, each once.
#[derive(Default)]
struct Queue {
    paths: VecDeque<String>,
    /// Lowercase.
    queued: HashSet<String>,
}

impl Queue {
    fn push(&mut self, path: String, limit: usize) -> bool {
        let key = path.to_ascii_lowercase();
        if self.queued.contains(&key) {
            return true;
        }
        if self.paths.len() >= limit {
            return false;
        }
        self.queued.insert(key);
        self.paths.push_back(path);
        true
    }

    fn pop(&mut self) -> Option<String> {
        let path = self.paths.pop_front()?;
        self.queued.remove(&path.to_ascii_lowercase());
        Some(path)
    }

    /// Empties the queue and tells how many were in it.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn drop_all(&mut self) -> usize {
        self.queued.clear();
        self.paths.drain(..).count()
    }
}

/// The jobs waiting.
#[derive(Default)]
struct Queues {
    started: Queue,
    autostart: Queue,
    /// Started programs taken in a row while an autostart target waited.
    streak: u32,
}

impl Queues {
    /// Queues `job`; `false` when it has to be dropped.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn push(&mut self, job: FactsJob) -> bool {
        match job {
            FactsJob::Started(path) => self.started.push(path, MAX_STARTED),
            FactsJob::Background(path) => self.autostart.push(path, MAX_AUTOSTART),
        }
    }

    /// Started programs first, without ever starving the autostart targets.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn pop(&mut self) -> Option<FactsJob> {
        let waiting = !self.autostart.paths.is_empty();
        if waiting && (self.streak >= AUTOSTART_EVERY - 1 || self.started.paths.is_empty()) {
            self.streak = 0;
            return self.autostart.pop().map(FactsJob::Background);
        }
        let path = self.started.pop()?;
        self.streak = if waiting { self.streak + 1 } else { 0 };
        Some(FactsJob::Started(path))
    }
}

/// Sends the facts of each file received until the queue closes, using at most a quarter of
/// a core. `now` is the clock. Once
/// `stopping`, the autostart targets still waiting, and the started programs that cannot be
/// done within [`CLOSE_LIMIT`], are counted as lost.
#[cfg(windows)]
pub(crate) fn run(
    rx: Receiver<FactsJob>,
    outbox: &Outbox,
    now: impl Fn() -> Instant,
    stopping: &AtomicBool,
) {
    // SAFETY: enables background I/O and CPU scheduling priority for this worker thread.
    let mut background =
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0 };
    // Restores normal priority, so that a stop is not held back.
    let mut foreground = || {
        if std::mem::take(&mut background) {
            // SAFETY: undoes the `THREAD_MODE_BACKGROUND_BEGIN` of this thread.
            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }
    };

    let mut cache = FactsCache::default();
    let mut queues = Queues::default();
    let queue = |queues: &mut Queues, job| {
        if !queues.push(job) {
            outbox.lose();
        }
    };
    let mut deadline = None;
    let mut pace = Pace::default();
    loop {
        // Not for ever: a busy sender must not hold back the work.
        for job in rx.try_iter().take(MAX_AUTOSTART) {
            queue(&mut queues, job);
        }
        if stopping.load(Ordering::Acquire) {
            foreground();
            // Hundreds of files can be waiting, far more than a stop may take.
            for _ in 0..queues.autostart.drop_all() {
                outbox.lose();
            }
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + CLOSE_LIMIT);
            if Instant::now() >= deadline {
                for _ in 0..queues.started.drop_all() {
                    outbox.lose();
                }
                break;
            }
        }
        // In short sleeps: a stop is not held back and what comes is still queued by kind.
        if !stopping.load(Ordering::Acquire) {
            let pause = pace.pause(Instant::now(), thread_cpu());
            if !pause.is_zero() {
                thread::sleep(pause.min(Duration::from_millis(50)));
                continue;
            }
        }
        match queues.pop() {
            Some(job) => examine(job, &mut cache, outbox, &now),
            None => match rx.recv() {
                Ok(job) => queue(&mut queues, job),
                Err(_) => break,
            },
        }
    }
    foreground();
}

/// The CPU time this thread has used.
#[cfg(windows)]
fn thread_cpu() -> Duration {
    let mut times = [FILETIME::default(); 4];
    let times_of = times.as_mut_ptr();
    // SAFETY: the pseudo handle of this thread and four valid outputs.
    unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            times_of,
            times_of.add(1),
            times_of.add(2),
            times_of.add(3),
        );
    }
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    // Kernel and user time, in units of 100 ns.
    Duration::from_nanos(
        ticks(times[2])
            .saturating_add(ticks(times[3]))
            .saturating_mul(100),
    )
}

#[cfg(windows)]
fn examine(job: FactsJob, cache: &mut FactsCache, outbox: &Outbox, now: &impl Fn() -> Instant) {
    // The facts of an autostart target are wanted even when they were just sent.
    let (path, always) = match job {
        FactsJob::Started(path) => (path, false),
        FactsJob::Background(path) => (path, true),
    };
    // What to remember once the facts are queued.
    let mut remember = None;
    // Opening a network path would reach the network, so its facts stay unknown.
    let facts = if !is_local(&path) {
        FileFacts {
            path: event_path(path),
            sha256: None,
            signature: None,
            from_internet: None,
            hidden: None,
        }
    } else {
        let key = path.to_ascii_lowercase();
        let file = literal(&path);
        let stamp = file_stamp(&file);
        match cache.lookup(&key, stamp, now(), always) {
            Lookup::Fresh => return,
            Lookup::Resend(facts) => {
                remember = stamp.map(|stamp| (key, stamp));
                facts
            }
            Lookup::Examine => {
                let raw = file_facts(&file);
                // An unreadable (for example locked) file is retried next time.
                if raw.sha256.is_some() {
                    remember = stamp.map(|stamp| (key, stamp));
                }
                to_file_facts(event_path(path), raw)
            }
        }
    };

    let event = Event {
        at: now_timestamp(),
        kind: EventKind::FileFacts {
            facts: facts.clone(),
        },
    };
    if outbox.send(event)
        && let Some((key, stamp)) = remember
    {
        cache.sent(key, stamp, facts, now());
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::WinPath;

    use super::*;

    fn facts() -> FileFacts {
        FileFacts {
            path: WinPath::new(r"C:\a.exe"),
            sha256: None,
            signature: None,
            from_internet: Some(false),
            hidden: Some(false),
        }
    }

    #[test]
    fn resends_after_an_hour_and_examines_a_changed_file_at_once() {
        let stamp = FileStamp {
            size: 3,
            ..FileStamp::default()
        };
        let changed = FileStamp { size: 4, ..stamp };
        let start = Instant::now();
        let mut cache = FactsCache::default();
        assert_eq!(
            cache.lookup("a", Some(stamp), start, false),
            Lookup::Examine
        );
        cache.sent("a".to_owned(), stamp, facts(), start);

        let almost = start + Duration::from_secs(3599);
        assert_eq!(cache.lookup("a", Some(stamp), almost, false), Lookup::Fresh);
        assert_eq!(
            cache.lookup("a", Some(changed), almost, false),
            Lookup::Examine
        );
        assert_eq!(cache.lookup("a", None, almost, false), Lookup::Examine);

        let hour = start + Duration::from_secs(3600);
        assert_eq!(
            cache.lookup("a", Some(stamp), hour, false),
            Lookup::Resend(facts())
        );
        cache.sent("a".to_owned(), stamp, facts(), hour);
        assert_eq!(cache.lookup("a", Some(stamp), hour, false), Lookup::Fresh);
    }

    #[test]
    fn the_queues_are_bounded_and_hold_each_path_once() {
        let started = |n: usize| FactsJob::Started(format!(r"C:\{n}.exe"));
        let autostart = |n: usize| FactsJob::Background(format!(r"C:\{n}.exe"));
        let mut queues = Queues::default();
        for n in 0..MAX_STARTED {
            assert!(queues.push(started(n)));
        }
        for n in 0..MAX_AUTOSTART {
            assert!(queues.push(autostart(n)));
        }
        assert!(!queues.push(started(MAX_STARTED)));
        assert!(!queues.push(autostart(MAX_AUTOSTART)));
        // Already waiting: nothing is added and nothing is lost.
        assert!(queues.push(started(0)));
        assert!(queues.push(FactsJob::Background(r"c:\0.EXE".to_owned())));
        let count = std::iter::from_fn(|| queues.pop()).count();
        assert_eq!(count, MAX_STARTED + MAX_AUTOSTART);
        assert!(queues.push(started(0)), "once taken it can be queued again");
        assert!(queues.pop().is_some());
    }

    #[test]
    fn started_programs_do_not_starve_autostart_targets() {
        let mut queues = Queues::default();
        for n in 0..32 {
            queues.push(FactsJob::Started(format!("s{n}")));
        }
        queues.push(FactsJob::Background("a".to_owned()));
        queues.push(FactsJob::Background("b".to_owned()));
        let autostarts: Vec<usize> = std::iter::from_fn(|| queues.pop())
            .enumerate()
            .filter(|(_, job)| matches!(job, FactsJob::Background(_)))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(autostarts, [7, 15]);
    }

    #[test]
    fn the_worker_keeps_to_a_quarter_of_a_core() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let ms = Duration::from_millis;
        let mut pace = Pace::default();
        assert_eq!(pace.pause(at(0), ms(100)), ms(0));
        assert_eq!(pace.pause(at(400), ms(599)), ms(0));
        // 500 ms used: the next job waits for the rest of the two seconds.
        assert_eq!(pace.pause(at(600), ms(600)), ms(1400));
        assert_eq!(pace.pause(at(2000), ms(600)), ms(0));
        // A long job is paid for in full.
        assert_eq!(pace.pause(at(5000), ms(3600)), ms(9000));
        assert_eq!(pace.pause(at(14_000), ms(3600)), ms(0));
        // Little use never waits.
        for step in 1..100 {
            assert_eq!(pace.pause(at(14_000 + step * 100), ms(3600 + step)), ms(0));
        }
    }

    #[cfg(windows)]
    mod worker {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;
        use std::thread;

        use super::*;

        fn temp(name: &str) -> std::path::PathBuf {
            std::env::temp_dir().join(format!("tripwarden-{name}-{}.bin", std::process::id()))
        }

        fn facts_of(event: Event) -> FileFacts {
            match event.kind {
                EventKind::FileFacts { facts } => facts,
                other => panic!("expected FileFacts, got {other:?}"),
            }
        }

        fn facts_events(paths: &[String]) -> Vec<Event> {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for path in paths {
                facts_tx
                    .send(FactsJob::Started(path.clone()))
                    .expect("queue path");
            }
            drop(facts_tx);
            let outbox = Outbox::new(writer_tx);
            run(facts_rx, &outbox, Instant::now, &AtomicBool::new(false));
            drop(outbox);
            writer_rx.iter().collect()
        }

        #[test]
        fn resends_after_an_hour_and_sees_a_change_that_restores_size_and_date() {
            let path = temp("cache-test");
            let sentinel = temp("cache-sentinel");
            std::fs::write(&path, b"first version").expect("write initial file");
            std::fs::write(&sentinel, b"sentinel").expect("write sentinel file");
            let path_str = path.to_string_lossy().into_owned();
            let sentinel_str = sentinel.to_string_lossy().into_owned();

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Arc::new(Outbox::new(writer_tx));
            let worker_outbox = Arc::clone(&outbox);
            let later = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&later);
            let start = Instant::now();
            let handle = thread::spawn(move || {
                let now = || start + Duration::from_secs(clock.load(Ordering::SeqCst));
                run(facts_rx, &worker_outbox, now, &AtomicBool::new(false));
            });
            let send = |path: &String| {
                facts_tx
                    .send(FactsJob::Started(path.clone()))
                    .expect("send path");
            };
            let next = || facts_of(writer_rx.recv().expect("receive FileFacts"));

            // The sentinel shows that the duplicate before it was processed and skipped.
            send(&path_str);
            send(&path_str);
            send(&sentinel_str);
            let first = next();
            assert!(next().path.text.ends_with(&sentinel_str));

            // An hour later the facts of the unchanged file are sent again.
            later.store(3600, Ordering::SeqCst);
            send(&path_str);
            assert_eq!(next(), first);

            // Other content with the same size and date, which any program can set.
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .expect("modification time");
            std::fs::write(&path, b"other version").expect("rewrite file");
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_modified(modified))
                .expect("restore modification time");
            send(&path_str);
            let changed = next();
            assert!(first.sha256.is_some() && changed.sha256.is_some());
            assert_ne!(first.sha256, changed.sha256);

            drop(facts_tx);
            handle.join().expect("join facts worker");
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&sentinel);
            assert_eq!(outbox.lost(), 0);
            drop(outbox);
            assert!(writer_rx.recv().is_err(), "expected no extra FileFacts");
        }

        #[test]
        fn retries_a_locked_file() {
            use std::os::windows::fs::OpenOptionsExt;

            let path = temp("locked-test");
            std::fs::write(&path, b"locked").expect("write file");
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .expect("lock file");
            let path_str = path.to_string_lossy().into_owned();

            // A path waits only once in each queue: one attempt comes from each.
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for job in [
                FactsJob::Started(path_str.clone()),
                FactsJob::Background(path_str),
            ] {
                facts_tx.send(job).expect("queue path");
            }
            drop(facts_tx);
            run(
                facts_rx,
                &Outbox::new(writer_tx),
                Instant::now,
                &AtomicBool::new(false),
            );
            let events: Vec<Event> = writer_rx.iter().collect();

            drop(lock);
            let _ = std::fs::remove_file(&path);
            assert_eq!(
                events.len(),
                2,
                "a file that was not hashed must be retried"
            );
        }

        #[test]
        fn facts_dropped_by_a_full_channel_are_not_cached() {
            let paths = ["full-a", "full-b"].map(|name| {
                let path = temp(name);
                std::fs::write(&path, name).expect("write file");
                path
            });
            let [first, second] = paths.each_ref().map(|p| p.to_string_lossy().into_owned());

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            // Room for one event only, and nobody reads while the worker runs.
            let (writer_tx, _writer_rx) = mpsc::sync_channel(1);
            for job in [
                FactsJob::Started(first),
                FactsJob::Started(second.clone()),
                FactsJob::Background(second),
            ] {
                facts_tx.send(job).expect("queue path");
            }
            drop(facts_tx);
            let outbox = Outbox::new(writer_tx);
            run(facts_rx, &outbox, Instant::now, &AtomicBool::new(false));
            for path in paths {
                let _ = std::fs::remove_file(path);
            }

            assert_eq!(outbox.lost(), 2, "both sends of b must be tried");
        }

        #[test]
        fn an_autostart_target_is_sent_even_when_just_examined() {
            let path = temp("forced");
            std::fs::write(&path, b"x").expect("write file");
            let text = path.to_string_lossy().into_owned();
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for job in [FactsJob::Started(text.clone()), FactsJob::Background(text)] {
                facts_tx.send(job).expect("queue path");
            }
            drop(facts_tx);
            run(
                facts_rx,
                &Outbox::new(writer_tx),
                Instant::now,
                &AtomicBool::new(false),
            );
            let _ = std::fs::remove_file(path);
            assert_eq!(writer_rx.iter().count(), 2);
        }

        #[test]
        fn autostart_targets_wait_for_started_programs() {
            let paths = ["order-a", "order-b"].map(|name| {
                let path = temp(name);
                std::fs::write(&path, name).expect("write file");
                path
            });
            let [low, high] = paths.each_ref().map(|p| p.to_string_lossy().into_owned());
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for job in [FactsJob::Background(low), FactsJob::Started(high.clone())] {
                facts_tx.send(job).expect("queue path");
            }
            drop(facts_tx);
            run(
                facts_rx,
                &Outbox::new(writer_tx),
                Instant::now,
                &AtomicBool::new(false),
            );
            let first = facts_of(writer_rx.recv().expect("receive FileFacts"));
            for path in paths {
                let _ = std::fs::remove_file(path);
            }
            assert!(first.path.text.ends_with(&high));
        }

        #[test]
        fn a_stop_leaves_the_autostart_targets_and_counts_them() {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for path in [r"C:\a.exe", r"C:\b.exe"] {
                facts_tx
                    .send(FactsJob::Background(path.to_owned()))
                    .expect("queue path");
            }
            drop(facts_tx);
            let outbox = Outbox::new(writer_tx);
            run(facts_rx, &outbox, Instant::now, &AtomicBool::new(true));
            assert_eq!(outbox.lost(), 2);
            outbox.close(0);
            assert!(matches!(
                writer_rx.iter().map(|e| e.kind).collect::<Vec<_>>()[..],
                [EventKind::EventsLost { count: 2 }]
            ));
        }

        #[test]
        fn a_name_that_ends_with_a_dot_is_not_another_file() {
            let innocent = temp("dot.exe");
            let dotted = format!("{}.", innocent.to_string_lossy());
            let verbatim = format!(r"\\?\{dotted}");
            std::fs::write(&innocent, b"innocent").expect("write file");
            std::fs::write(&verbatim, b"another program").expect("write dotted file");

            let events = facts_events(&[innocent.to_string_lossy().into_owned(), dotted.clone()]);
            let _ = std::fs::remove_file(&innocent);
            let _ = std::fs::remove_file(&verbatim);

            let facts: Vec<FileFacts> = events.into_iter().map(facts_of).collect();
            assert_eq!(facts.len(), 2);
            assert_eq!(facts[1].path.text, dotted);
            assert!(
                facts
                    .iter()
                    .all(|f| f.sha256.is_some() && f.hidden == Some(false))
            );
            assert_ne!(facts[0].sha256, facts[1].sha256);
        }

        #[test]
        fn does_not_open_unc_paths() {
            let path = temp("unc-test");
            std::fs::write(&path, b"reachable through this PC as a server").expect("write file");
            let full = path.to_string_lossy().into_owned();
            let share = format!(r"\\localhost\{}", full.replacen(':', "$", 1));

            let events = facts_events(&[share]);

            let _ = std::fs::remove_file(&path);
            assert!(matches!(
                events.as_slice(),
                [Event {
                    kind: EventKind::FileFacts {
                        facts: FileFacts {
                            sha256: None,
                            signature: None,
                            from_internet: None,
                            hidden: None,
                            ..
                        }
                    },
                    ..
                }]
            ));
        }
    }
}
