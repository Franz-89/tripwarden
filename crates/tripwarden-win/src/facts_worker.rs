//! File facts for started programs and autostart targets, computed on a background thread and
//! resent hourly.

use std::collections::HashMap;
#[cfg(windows)]
use std::collections::VecDeque;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime};

use tripwarden_core::FileFacts;
#[cfg(windows)]
use tripwarden_core::{Event, EventKind};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
};

#[cfg(windows)]
use crate::collector::{Outbox, event_path, now_timestamp};
#[cfg(windows)]
use crate::file_facts::{file_facts, to_file_facts};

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
    /// The target of an autostart: done when no started program is waiting.
    Autostart(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub size: u64,
    pub modified: Option<SystemTime>,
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
    /// What to do for a starting program whose file now has `stamp` (`None`: unknown).
    pub(crate) fn lookup(&self, key: &str, stamp: Option<FileStamp>, now: Instant) -> Lookup {
        match self.files.get(key) {
            Some(sent) if stamp == Some(sent.stamp) => {
                if now.saturating_duration_since(sent.at) < RESEND_AFTER {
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

/// Sends the facts of each file received until the queue closes. `now` is the clock. Once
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
    let (mut started, mut autostart) = (VecDeque::new(), VecDeque::new());
    let mut deadline = None;
    loop {
        while let Ok(job) = rx.try_recv() {
            sort(job, &mut started, &mut autostart);
        }
        if stopping.load(Ordering::Acquire) {
            foreground();
            // Hundreds of files can be waiting, far more than a stop may take.
            for _ in autostart.drain(..) {
                outbox.lose();
            }
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + CLOSE_LIMIT);
            if Instant::now() >= deadline {
                for _ in started.drain(..) {
                    outbox.lose();
                }
                break;
            }
        }
        match started.pop_front().or_else(|| autostart.pop_front()) {
            Some(path) => examine(path, &mut cache, outbox, &now),
            None => match rx.recv() {
                Ok(job) => sort(job, &mut started, &mut autostart),
                Err(_) => break,
            },
        }
    }
    foreground();
}

#[cfg(windows)]
fn sort(job: FactsJob, started: &mut VecDeque<String>, autostart: &mut VecDeque<String>) {
    match job {
        FactsJob::Started(path) => started.push_back(path),
        FactsJob::Autostart(path) => autostart.push_back(path),
    }
}

#[cfg(windows)]
fn examine(path: String, cache: &mut FactsCache, outbox: &Outbox, now: &impl Fn() -> Instant) {
    // What to remember once the facts are queued.
    let mut remember = None;
    // Opening a UNC path would reach the network, so its facts stay unknown.
    let facts = if path.starts_with(r"\\") {
        FileFacts {
            path: event_path(path),
            sha256: None,
            signature: None,
            from_internet: None,
            hidden: None,
        }
    } else {
        let key = path.to_ascii_lowercase();
        let stamp = std::fs::metadata(&path).ok().map(|meta| FileStamp {
            size: meta.len(),
            modified: meta.modified().ok(),
        });
        match cache.lookup(&key, stamp, now()) {
            Lookup::Fresh => return,
            Lookup::Resend(facts) => {
                remember = stamp.map(|stamp| (key, stamp));
                facts
            }
            Lookup::Examine => {
                let raw = file_facts(Path::new(&path));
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
            modified: None,
        };
        let changed = FileStamp { size: 4, ..stamp };
        let start = Instant::now();
        let mut cache = FactsCache::default();
        assert_eq!(cache.lookup("a", Some(stamp), start), Lookup::Examine);
        cache.sent("a".to_owned(), stamp, facts(), start);

        let almost = start + Duration::from_secs(3599);
        assert_eq!(cache.lookup("a", Some(stamp), almost), Lookup::Fresh);
        assert_eq!(cache.lookup("a", Some(changed), almost), Lookup::Examine);
        assert_eq!(cache.lookup("a", None, almost), Lookup::Examine);

        let hour = start + Duration::from_secs(3600);
        assert_eq!(
            cache.lookup("a", Some(stamp), hour),
            Lookup::Resend(facts())
        );
        cache.sent("a".to_owned(), stamp, facts(), hour);
        assert_eq!(cache.lookup("a", Some(stamp), hour), Lookup::Fresh);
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
        fn caches_by_path_size_and_mtime_and_resends_after_an_hour() {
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

            // Same size and date but other content: an hour later the old facts are sent again,
            // which shows that they were not computed again.
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .expect("modification time");
            std::fs::write(&path, b"other version").expect("rewrite file");
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_modified(modified))
                .expect("restore modification time");
            later.store(3600, Ordering::SeqCst);
            send(&path_str);
            assert_eq!(next(), first);

            // A new size is examined at once.
            std::fs::write(&path, b"second longer version").expect("rewrite file");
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

            let events = facts_events(&[path_str.clone(), path_str]);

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
            for path in [first, second.clone(), second] {
                facts_tx.send(FactsJob::Started(path)).expect("queue path");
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
        fn autostart_targets_wait_for_started_programs() {
            let paths = ["order-a", "order-b"].map(|name| {
                let path = temp(name);
                std::fs::write(&path, name).expect("write file");
                path
            });
            let [low, high] = paths.each_ref().map(|p| p.to_string_lossy().into_owned());
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for job in [FactsJob::Autostart(low), FactsJob::Started(high.clone())] {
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
                    .send(FactsJob::Autostart(path.to_owned()))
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
        fn does_not_open_unc_paths() {
            let path = temp("unc-test");
            std::fs::write(&path, b"reachable through a \\\\ prefix").expect("write file");
            // A verbatim path is local but starts with two backslashes, like a UNC path.
            let unc_like = format!(r"\\?\{}", path.display());

            let events = facts_events(&[unc_like]);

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
