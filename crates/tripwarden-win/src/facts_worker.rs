//! File facts for started programs and autostart targets, computed on a background thread and
//! resent hourly. Those of files that have not changed are kept in one file between runs.

#[cfg(windows)]
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::mpsc::{SyncSender, TrySendError};
#[cfg(windows)]
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tripwarden_core::FileFacts;
#[cfg(windows)]
use tripwarden_core::{Event, EventKind, Unexamined};
#[cfg(windows)]
use windows_sys::Win32::Foundation::FILETIME;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetThreadTimes, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
    THREAD_MODE_BACKGROUND_END,
};

#[cfg(windows)]
use crate::actions::open_followed;
use crate::check::CheckRun;
#[cfg(windows)]
use crate::collector::{Outbox, event_path, now_timestamp};
#[cfg(windows)]
use crate::file_facts::{
    close_record, file_facts_unless, file_stamp, hidden_now, is_gone, no_writer, real_path_of,
    stamp_of, to_file_facts, why_refused,
};
#[cfg(windows)]
use crate::winpath::{literal, patience};

/// Most files remembered as already examined; beyond it the least recently used leave.
const CACHE_CAPACITY: usize = 4096;
/// Most bytes of one file in the cache file; a longer entry is not kept.
const MAX_ENTRY_BYTES: usize = 2 * 1024;
/// Most bytes read of the cache file: a longer one is not ours.
const MAX_CACHE_BYTES: usize = CACHE_CAPACITY * (MAX_ENTRY_BYTES + 1) + 128;
/// How the cache file begins; the number is that of its format.
const CACHE_HEADER: &str = "tripwarden-facts 3";
/// A changed cache is written at most this often, and when the worker stops.
#[cfg(windows)]
const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);
/// Facts read this long ago are read again: a certificate can be revoked meanwhile.
const STALE_AFTER_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Old facts are read again one file at a time, this far apart.
#[cfg(windows)]
const REFRESH_EVERY: Duration = Duration::from_secs(10);
/// How long an idle worker waits before looking at what is due.
#[cfg(windows)]
const IDLE_TICK: Duration = Duration::from_secs(1);
/// Facts of a program that starts are sent again after this long.
const RESEND_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long a stopping worker still works on the programs that have started.
#[cfg(windows)]
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// A file to examine.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) enum FactsJob {
    /// The image of a program that started.
    Started(String),
    /// The target of an autostart, or a program already running at the start: done when no
    /// started program is waiting, or one time in eight, and sent even if just sent.
    Background(String),
    /// A file whose facts are old: read again even if it has not changed.
    Refresh(String),
    /// A file that was held or missing, read again; the worker gives it to itself.
    Retry(String),
    /// Every file of a full check, to be read again when nothing else is waiting.
    Check {
        files: VecDeque<String>,
        run: Arc<CheckRun>,
    },
    /// One of them, as the queues give it out.
    CheckFile(String, Arc<CheckRun>),
}

/// How far the worker has come.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    examined: AtomicU64,
    cached: AtomicU64,
    /// Background jobs sent and not done.
    waiting: AtomicU64,
}

/// What the file facts thread has done since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FactsCounts {
    /// Files whose content was read.
    pub examined: u64,
    /// Facts sent again without reading the file.
    pub cached: u64,
    /// Autostart targets, and programs running at the start, not done: after a stop they are
    /// left for the next run.
    pub waiting: u64,
}

impl Progress {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn counts(&self) -> FactsCounts {
        FactsCounts {
            examined: self.examined.load(Ordering::Acquire),
            cached: self.cached.load(Ordering::Acquire),
            waiting: self.waiting.load(Ordering::Acquire),
        }
    }

    /// A background job is done, or was not queued after all.
    fn done(&self) {
        let less = |waiting: u64| Some(waiting.saturating_sub(1));
        let _ = self
            .waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, less);
    }
}

/// The sending end of the jobs.
pub(crate) struct FactsSender {
    pub tx: SyncSender<FactsJob>,
    pub progress: Arc<Progress>,
}

impl FactsSender {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn try_send(&self, job: FactsJob) -> Result<(), TrySendError<FactsJob>> {
        let background = matches!(job, FactsJob::Background(_));
        if background {
            self.progress.waiting.fetch_add(1, Ordering::AcqRel);
        }
        let sent = self.tx.try_send(job);
        if background && sent.is_err() {
            self.progress.done();
        }
        sent
    }
}

/// What tells a file apart from what it was. Any program can set the size and the times of a
/// file back; its identity and its number in the change journal of the disk it cannot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileStamp {
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// Volume and file identifier; `None` where the file system has none.
    pub id: Option<(u64, [u8; 16])>,
    /// When the file or its attributes last changed; a program can set it.
    pub changed: Option<i64>,
    /// The last record about the file in the change journal (USN); `None` without a journal.
    pub usn: Option<i64>,
}

impl FileStamp {
    /// Whether an equal stamp, taken right after closing the journal record, still means the
    /// same content later.
    fn lasts(&self) -> bool {
        self.id.is_some() && self.modified.is_some() && self.changed.is_some() && self.usn.is_some()
    }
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
    /// When they were sent in this run.
    at: Option<Instant>,
    /// When they were read from the content, in Unix milliseconds.
    read: i64,
    /// The higher, the more recently used.
    used: u64,
    /// Whether they can be used again for an equal stamp, also by a later run.
    keep: bool,
    /// Already given out to be read again.
    refreshed: bool,
}

/// One line of the cache file.
#[derive(Serialize, Deserialize)]
struct Stored {
    stamp: FileStamp,
    facts: FileFacts,
    read: i64,
}

/// The facts last sent for each file, by lowercase path.
#[derive(Default)]
pub(crate) struct FactsCache {
    files: HashMap<String, Sent>,
    uses: u64,
    /// `uses` when the cache was loaded: what is above was used in this run.
    loaded: u64,
    /// The cache file no longer says what is here.
    changed: bool,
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
            // Without a journal number, or with a writer at the time, an equal stamp says
            // nothing.
            Some(sent) if stamp == Some(sent.stamp) && sent.keep && sent.stamp.lasts() => {
                let just = sent
                    .at
                    .is_some_and(|at| now.saturating_duration_since(at) < RESEND_AFTER);
                if !always && just {
                    Lookup::Fresh
                } else {
                    Lookup::Resend(sent.facts.clone())
                }
            }
            _ => Lookup::Examine,
        }
    }

    /// Remembers facts read at `read` and queued for the caller.
    pub(crate) fn examined(
        &mut self,
        key: String,
        stamp: FileStamp,
        facts: FileFacts,
        now: Instant,
        read: i64,
        keep: bool,
    ) {
        if self.files.len() >= CACHE_CAPACITY && !self.files.contains_key(&key) {
            let oldest = self.files.iter().min_by_key(|(_, sent)| sent.used);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                self.files.remove(&oldest);
            }
        }
        self.uses += 1;
        let sent = Sent {
            stamp,
            facts,
            at: Some(now),
            read,
            used: self.uses,
            keep,
            refreshed: false,
        };
        self.changed = true;
        self.files.insert(key, sent);
    }

    /// Facts that were remembered have been queued again, as they are now.
    pub(crate) fn resent(&mut self, key: &str, facts: FileFacts, now: Instant) {
        if let Some(sent) = self.files.get_mut(key) {
            self.uses += 1;
            sent.used = self.uses;
            sent.at = Some(now);
            sent.facts = facts;
            // The order of use is written too.
            self.changed = true;
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn forget(&mut self, key: &str) {
        self.changed |= self.files.remove(key).is_some();
    }

    /// The path of the oldest file used in this run whose facts are too old at `wall`; each is
    /// given out once.
    pub(crate) fn stale(&mut self, wall: i64) -> Option<String> {
        let old = |read: i64| {
            let age = wall.saturating_sub(read);
            // A time far ahead means that the clock was wrong then.
            !(-STALE_AFTER_MS..STALE_AFTER_MS).contains(&age)
        };
        let due = self
            .files
            .values_mut()
            .filter(|sent| sent.used > self.loaded && !sent.refreshed && old(sent.read))
            .min_by_key(|sent| sent.read)?;
        due.refreshed = true;
        Some(due.facts.path.text.clone())
    }

    /// The content of the cache file, least recently used first.
    fn to_bytes(&self) -> Vec<u8> {
        let mut kept: Vec<&Sent> = self.files.values().filter(|sent| sent.keep).collect();
        kept.sort_by_key(|sent| sent.used);
        let mut body = Vec::new();
        let mut count = 0;
        for sent in kept {
            let stored = Stored {
                stamp: sent.stamp,
                facts: sent.facts.clone(),
                read: sent.read,
            };
            if let Ok(line) = serde_json::to_vec(&stored)
                && line.len() <= MAX_ENTRY_BYTES
            {
                body.extend(line);
                body.push(b'\n');
                count += 1;
            }
        }
        let mut bytes = format!("{CACHE_HEADER} {count} {:016x}\n", checksum(&body)).into_bytes();
        bytes.extend(body);
        bytes
    }

    /// The cache that `bytes` hold; empty when anything about them is wrong.
    fn from_bytes(bytes: &[u8]) -> Self {
        Self::parse(bytes).unwrap_or_default()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_CACHE_BYTES {
            return None;
        }
        let end = bytes.iter().position(|&byte| byte == b'\n')?;
        let header = std::str::from_utf8(bytes.get(..end)?).ok()?;
        let body = bytes.get(end + 1..)?;
        let (count, sum) = header
            .strip_prefix(CACHE_HEADER)?
            .strip_prefix(' ')?
            .split_once(' ')?;
        let count: usize = count.parse().ok()?;
        if count > CACHE_CAPACITY || u64::from_str_radix(sum, 16).ok()? != checksum(body) {
            return None;
        }
        let mut cache = Self::default();
        for line in body.split_inclusive(|&byte| byte == b'\n') {
            let line = line.strip_suffix(b"\n")?;
            if line.len() > MAX_ENTRY_BYTES {
                return None;
            }
            let stored: Stored = serde_json::from_slice(line).ok()?;
            if !stored.stamp.lasts() {
                return None;
            }
            cache.uses += 1;
            let key = stored.facts.path.text.to_ascii_lowercase();
            let sent = Sent {
                stamp: stored.stamp,
                facts: stored.facts,
                at: None,
                read: stored.read,
                used: cache.uses,
                keep: true,
                refreshed: false,
            };
            cache.files.insert(key, sent);
        }
        cache.loaded = cache.uses;
        (cache.uses == count as u64).then_some(cache)
    }

    /// The cache kept in `file`; a missing or unusable one is empty.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn load(file: &Path) -> Self {
        let mut bytes = Vec::new();
        let read = File::open(file).and_then(|file| {
            file.take(MAX_CACHE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        });
        match read {
            Ok(_) => Self::from_bytes(&bytes),
            Err(_) => Self::default(),
        }
    }

    /// Writes `file` anew if something changed, all of it or nothing.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn save(&mut self, file: &Path) -> io::Result<()> {
        if !self.changed {
            return Ok(());
        }
        let new = file.with_extension("new");
        let mut out = File::create(&new)?;
        out.write_all(&self.to_bytes())?;
        out.sync_all()?;
        drop(out);
        std::fs::rename(&new, file)?;
        self.changed = false;
        Ok(())
    }
}

/// FNV-1a, against damage only: whoever can write the file can write any facts.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |sum, &byte| {
        (sum ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Most started programs and autostart targets waiting.
const MAX_STARTED: usize = 1024;
const MAX_AUTOSTART: usize = 4096;
/// While both wait, one job in this many is an autostart target.
const AUTOSTART_EVERY: u32 = 8;
/// While other jobs keep coming, one in this many is a file of the check, which would otherwise
/// never end.
const CHECK_ONE_IN: u32 = 8;

/// How long after a file was found held it is tried again. Facts read within two minutes of a
/// start still count for what was started.
const RETRY_AFTER: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(90),
    Duration::from_secs(10 * 60),
];
/// Most held files waiting to be tried again.
const MAX_HELD: usize = 64;
/// Most missing files waiting to be looked for again. Their places are their own: whoever starts
/// programs and deletes them must not take those of the held ones.
const MAX_MISSING: usize = 32;

/// A file another program kept from being read, or one that was not there.
struct Held {
    path: String,
    missing: bool,
    since: Instant,
    tries: usize,
}

/// The held and the missing files to try again. A try can wait long for whoever holds the file, so
/// they are given out one at a time, with a job of another kind between two of them.
#[derive(Default)]
struct Retries {
    held: Vec<Held>,
    /// The last turn was a retry.
    just_tried: bool,
}

impl Retries {
    /// Remembers a file found held at `now`; when full, the newest is left out.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn add(&mut self, path: &str, now: Instant) {
        self.add_as(path, now, false);
    }

    fn add_as(&mut self, path: &str, now: Instant, missing: bool) {
        let most = if missing { MAX_MISSING } else { MAX_HELD };
        let alike = self.held.iter().filter(|held| held.missing == missing);
        if alike.count() < most && self.position(path).is_none() {
            self.held.push(Held {
                path: path.to_owned(),
                missing,
                since: now,
                tries: 0,
            });
        }
    }

    /// A file that was not there at `now`, `retry` when it was its turn to be tried. Returns
    /// whether to tell it: a program can put its file away for a moment, so it is looked for
    /// again, and one still missing is told once more at the last try.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn missing(&mut self, path: &str, now: Instant, retry: bool) -> bool {
        let known = self.position(path).is_some_and(|at| self.held[at].missing);
        if known && retry {
            let last = self.is_last(path);
            self.still_held(path);
            return last;
        }
        if !known {
            self.forget(path);
            self.add_as(path, now, true);
        }
        true
    }

    /// Whether a file that is there now was missing. It is not any more: what is found is news.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn came_back(&mut self, path: &str) -> bool {
        let missing = self.position(path).is_some_and(|at| self.held[at].missing);
        if missing {
            self.forget(path);
        }
        missing
    }

    fn position(&self, path: &str) -> Option<usize> {
        self.held
            .iter()
            .position(|held| held.path.eq_ignore_ascii_case(path))
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn forget(&mut self, path: &str) {
        if let Some(at) = self.position(path) {
            self.held.remove(at);
        }
    }

    /// Whether the try of `path` now under way is the last one.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_last(&self, path: &str) -> bool {
        self.position(path)
            .is_some_and(|at| self.held[at].tries + 1 >= RETRY_AFTER.len())
    }

    /// A retry found the file as before: it is forgotten after the last one.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn still_held(&mut self, path: &str) {
        if let Some(at) = self.position(path) {
            self.held[at].tries += 1;
            if self.held[at].tries >= RETRY_AFTER.len() {
                self.held.remove(at);
            }
        }
    }

    /// The file to try now, if any: never before a started program that waits.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn turn(&mut self, now: Instant, queues: &Queues) -> Option<String> {
        let others_first =
            !queues.started.paths.is_empty() || (self.just_tried && !queues.is_empty());
        let due = |held: &Held| held.since + RETRY_AFTER[held.tries];
        let next = (!others_first)
            .then(|| self.held.iter().min_by_key(|held| due(held)))
            .flatten()
            .filter(|held| due(held) <= now)
            .map(|held| held.path.clone());
        self.just_tried = next.is_some();
        next
    }
}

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

/// What became of a job given to a queue.
#[derive(Debug, PartialEq, Eq)]
enum Pushed {
    Queued,
    /// Its path was waiting already.
    Waiting,
    Full,
}

/// The paths of one kind waiting, each once.
#[derive(Default)]
struct Queue {
    paths: VecDeque<String>,
    /// Lowercase.
    queued: HashSet<String>,
}

impl Queue {
    fn push(&mut self, path: String, limit: usize) -> Pushed {
        let key = path.to_ascii_lowercase();
        if self.queued.contains(&key) {
            return Pushed::Waiting;
        }
        if self.paths.len() >= limit {
            return Pushed::Full;
        }
        self.queued.insert(key);
        self.paths.push_back(path);
        Pushed::Queued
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
    /// Jobs of the others taken in a row while the check waited.
    check_passed_over: u32,
    /// The files of the check under way still to be read.
    check: Option<(VecDeque<String>, Arc<CheckRun>)>,
}

impl Queues {
    /// Queues `job`.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn push(&mut self, job: FactsJob) -> Pushed {
        match job {
            FactsJob::Started(path) => self.started.push(path, MAX_STARTED),
            // Old facts and held files are not asked for through the channel.
            FactsJob::Background(path) | FactsJob::Refresh(path) | FactsJob::Retry(path) => {
                self.autostart.push(path, MAX_AUTOSTART)
            }
            // One check at a time: its list is bounded by what was listed for it.
            FactsJob::Check { files, run } => {
                self.check = Some((files, run));
                Pushed::Queued
            }
            FactsJob::CheckFile(path, run) => {
                self.check = Some(([path].into(), run));
                Pushed::Queued
            }
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_empty(&self) -> bool {
        self.started.paths.is_empty() && self.autostart.paths.is_empty() && self.check.is_none()
    }

    /// The next file of the check, forgetting one that is over or stopped.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn pop_check(&mut self) -> Option<FactsJob> {
        let (files, run) = self.check.as_mut()?;
        let next = if run.is_cancelled() {
            None
        } else {
            files.pop_front().map(|path| (path, Arc::clone(run)))
        };
        if next.is_none() || files.is_empty() {
            self.check = None;
        }
        next.map(|(path, run)| FactsJob::CheckFile(path, run))
    }

    /// Started programs first, without ever starving the autostart targets; the files of a
    /// check when neither waits, and now and then all the same.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn pop(&mut self) -> Option<FactsJob> {
        if self.check_passed_over >= CHECK_ONE_IN - 1
            && let Some(job) = self.pop_check()
        {
            self.check_passed_over = 0;
            return Some(job);
        }
        match self.pop_others() {
            Some(job) => {
                let waits = self.check.is_some();
                self.check_passed_over = if waits { self.check_passed_over + 1 } else { 0 };
                Some(job)
            }
            None => self.pop_check(),
        }
    }

    fn pop_others(&mut self) -> Option<FactsJob> {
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
/// a core. `now` is the clock and `file` where the facts are kept between runs. Once
/// `stopping`, the background jobs still waiting are left for the next run, and the started
/// programs that cannot be done within [`CLOSE_LIMIT`] are counted as lost.
#[cfg(windows)]
pub(crate) fn run(
    rx: Receiver<FactsJob>,
    outbox: &Outbox,
    now: impl Fn() -> Instant,
    stopping: &AtomicBool,
    file: Option<&Path>,
    progress: &Progress,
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

    let mut worker = Worker {
        cache: file.map_or_else(FactsCache::default, FactsCache::load),
        outbox,
        now,
        stopping,
        progress,
        close_by: OnceCell::new(),
        retries: Retries::default(),
    };
    let mut queues = Queues::default();
    let queue = |queues: &mut Queues, job: FactsJob| {
        let background = matches!(job, FactsJob::Background(_));
        let pushed = queues.push(job);
        if pushed == Pushed::Full {
            outbox.lose();
        }
        if background && pushed != Pushed::Queued {
            progress.done();
        }
    };
    // A cache that cannot be written only costs reading the files again.
    let save = |cache: &mut FactsCache| {
        if let Some(file) = file {
            let _ = cache.save(file);
        }
    };
    let (mut saved, mut refreshed) = ((worker.now)(), (worker.now)());
    let mut pace = Pace::default();
    loop {
        // Not for ever: a busy sender must not hold back the work.
        for job in rx.try_iter().take(MAX_AUTOSTART) {
            queue(&mut queues, job);
        }
        if stopping.load(Ordering::Acquire) {
            foreground();
            // They stay counted as waiting.
            queues.autostart.drop_all();
            queues.check = None;
            if worker.is_late() {
                for _ in 0..queues.started.drop_all() {
                    outbox.lose();
                }
            }
        } else {
            if (worker.now)().saturating_duration_since(saved) >= SAVE_EVERY {
                saved = (worker.now)();
                save(&mut worker.cache);
            }
            // In short sleeps: a stop is not held back and what comes is still queued by
            // kind.
            let pause = pace.pause(Instant::now(), thread_cpu());
            if !pause.is_zero() {
                thread::sleep(pause.min(Duration::from_millis(50)));
                continue;
            }
            if queues.is_empty()
                && (worker.now)().saturating_duration_since(refreshed) >= REFRESH_EVERY
                && let Some(path) = worker.cache.stale(now_timestamp().0)
            {
                refreshed = (worker.now)();
                let mut urgent = || {
                    for job in rx.try_iter().take(MAX_AUTOSTART) {
                        queue(&mut queues, job);
                    }
                    queues.started.pop().map(FactsJob::Started)
                };
                worker.examine(FactsJob::Refresh(path), &mut urgent);
            }
        }
        // A stop drops them: they are not waited for.
        let retry = (!stopping.load(Ordering::Acquire))
            .then(|| worker.retries.turn((worker.now)(), &queues))
            .flatten();
        match retry.map(FactsJob::Retry).or_else(|| queues.pop()) {
            Some(job) => {
                // The programs that start while a large target is read do not wait for it.
                let mut urgent = || {
                    for job in rx.try_iter().take(MAX_AUTOSTART) {
                        queue(&mut queues, job);
                    }
                    queues.started.pop().map(FactsJob::Started)
                };
                worker.examine(job, &mut urgent);
            }
            None => match rx.recv_timeout(IDLE_TICK) {
                Ok(job) => queue(&mut queues, job),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            },
        }
    }
    foreground();
    save(&mut worker.cache);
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
struct Worker<'a, N> {
    cache: FactsCache,
    outbox: &'a Outbox,
    now: N,
    stopping: &'a AtomicBool,
    progress: &'a Progress,
    /// Until when a stopping worker reads for the started programs.
    close_by: OnceCell<Instant>,
    retries: Retries,
}

#[cfg(windows)]
impl<N: Fn() -> Instant> Worker<'_, N> {
    /// Whether the worker is stopping and its time for started programs is over.
    fn is_late(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
            && Instant::now() >= *self.close_by.get_or_init(|| Instant::now() + CLOSE_LIMIT)
    }

    /// Does one job. While the content of anything but a started program is read, `urgent`
    /// gives the started programs waiting, which are done first.
    fn examine(&mut self, job: FactsJob, urgent: &mut dyn FnMut() -> Option<FactsJob>) {
        let counted = matches!(job, FactsJob::Background(_));
        let (path, started, refresh, retry) = match job {
            FactsJob::Started(path) => (path, true, false, false),
            FactsJob::Background(path) => (path, false, false, false),
            FactsJob::Refresh(path) => (path, false, true, false),
            FactsJob::Retry(path) => (path, false, false, true),
            FactsJob::CheckFile(path, run) => return self.check(path, &run, urgent),
            // The queues give out its files one at a time.
            FactsJob::Check { .. } => return,
        };
        let (outbox, stopping) = (self.outbox, self.stopping);
        let event = |facts: &FileFacts| Event {
            at: now_timestamp(),
            kind: EventKind::FileFacts {
                facts: facts.clone(),
            },
        };
        // What is not urgent can wait for room.
        let send = |facts: &FileFacts| {
            if started {
                outbox.send(event(facts))
            } else {
                outbox.send_waiting(event(facts), stopping)
            }
        };

        // Junctions are followed here, never to the network, and what they lead to is held:
        // every reading by name below reaches that same file. It is told by the path it came with.
        let reached = open_followed(&path, false);
        let gone = reached.as_ref().is_err_and(is_gone);
        let back = !gone && self.retries.came_back(&path);
        let retry = retry && !back;
        if let Err(error) = &reached {
            // What cannot be looked at must not pass for a file that is not there: Windows may
            // still run it.
            let why = (!gone).then(|| why_refused(error));
            let held = why == Some(Unexamined::Held);
            let mut told = !(retry && held);
            if gone {
                // Refreshing old facts takes no file away from those to look for again.
                if !refresh {
                    told = self.retries.missing(&path, (self.now)(), retry);
                }
            } else if retry && held {
                self.retries.still_held(&path);
            } else if !held {
                self.retries.forget(&path);
            } else if !refresh {
                self.retries.add(&path, (self.now)());
            }
            // Old facts are not replaced by unknown ones, and a retry that changes nothing
            // says nothing.
            if refresh {
                if why.is_none() {
                    self.cache.forget(&path.to_ascii_lowercase());
                }
            } else if told {
                send(&FileFacts {
                    real_path: None,
                    path: event_path(path.clone()),
                    sha256: None,
                    signature: None,
                    from_internet: None,
                    hidden: None,
                    unexamined: why,
                });
            }
        }
        if let Ok(reached) = reached {
            let key = path.to_ascii_lowercase();
            let file = literal(&reached.path);
            let stamp = file_stamp(&file);
            let mut known = if refresh || retry {
                Lookup::Examine
            } else {
                // The facts of an autostart target are wanted even when they were just sent, and
                // so are those of a file told as missing since then.
                let now = (self.now)();
                self.cache.lookup(&key, stamp, now, !started || back)
            };
            // A mapping made to write the file since then may not show in the journal yet.
            if matches!(known, Lookup::Resend(_)) {
                patience::new_file();
                // Nor are they sent for a file put in its place since it was opened.
                if !no_writer(&file) || !still_the_file(&reached.file, &file, stamp) {
                    known = Lookup::Examine;
                }
            }
            match known {
                Lookup::Fresh => {}
                Lookup::Resend(mut facts) => {
                    self.retries.forget(&path);
                    // A folder above may have been renamed or linked elsewhere since.
                    facts.real_path = real_path_of(&reached, &path);
                    facts.path = event_path(path);
                    // It also follows from the folder, which the stamp says nothing about.
                    facts.hidden = hidden_now(&file);
                    self.progress.cached.fetch_add(1, Ordering::AcqRel);
                    if send(&facts) {
                        self.cache.resent(&key, facts, (self.now)());
                    }
                }
                Lookup::Examine if refresh && stamp.is_none() => self.cache.forget(&key),
                Lookup::Examine => {
                    // Before the stamp: whatever writes the file from here on gets a record.
                    let closed = close_record(&file);
                    let stamp = file_stamp(&file);
                    // Whether a read that takes long is to be left.
                    let mut give_up = || {
                        if started {
                            return self.is_late();
                        }
                        while !stopping.load(Ordering::Acquire)
                            && let Some(job) = urgent()
                        {
                            self.examine(job, &mut || None);
                        }
                        stopping.load(Ordering::Acquire)
                    };
                    let Some(raw) = file_facts_unless(&file, &mut give_up) else {
                        // Left for the next run; a started program will not be seen again.
                        if started {
                            self.outbox.lose();
                        }
                        return;
                    };
                    // An unreadable (for example locked) file is retried next time, and old
                    // facts are not replaced by unknown ones.
                    let read = raw.sha256.is_some();
                    // Read by name: of another file, if this one was moved meanwhile.
                    let moved = !still_the_file(&reached.file, &file, stamp);
                    let held = moved || raw.unexamined == Some(Unexamined::Held);
                    // The same file, still changing at the last try, is told: a program must not
                    // stay untold by touching it over and over.
                    let changing = moved
                        && retry
                        && self.retries.is_last(&path)
                        && same_identity(&reached.file, &file);
                    // A retry that changes nothing says nothing.
                    let wanted = changing || !moved && if retry { !held } else { read || !refresh };
                    if !retry || wanted {
                        self.progress.examined.fetch_add(1, Ordering::AcqRel);
                    }
                    if retry && held {
                        self.retries.still_held(&path);
                    } else if !held {
                        self.retries.forget(&path);
                    } else if !refresh {
                        self.retries.add(&path, (self.now)());
                    }
                    if wanted {
                        // Changing facts are of the held file, since its name still tells it;
                        // without file numbers that cannot be said.
                        let held_one = !moved
                            || changing && stamp_of(&reached.file).is_some_and(|s| s.id.is_some());
                        let real = held_one.then(|| real_path_of(&reached, &path));
                        let mut facts = to_file_facts(event_path(path), raw);
                        facts.real_path = real.flatten();
                        if changing {
                            // What was read belongs to no one state of the file.
                            facts.sha256 = None;
                            facts.signature = None;
                            facts.from_internet = None;
                            facts.hidden = None;
                            facts.unexamined = Some(Unexamined::Held);
                        }
                        if send(&facts)
                            && !changing
                            && read
                            && let Some(stamp) = stamp
                        {
                            self.remember(key, &file, (stamp, closed), facts);
                        }
                    }
                }
            }
        }
        if counted {
            self.progress.done();
        }
    }

    /// Keeps facts just read and sent, taken with `stamp` after the journal record `closed`.
    fn remember(
        &mut self,
        key: String,
        file: &Path,
        (stamp, closed): (FileStamp, Option<i64>),
        facts: FileFacts,
    ) {
        // Not to be used again if it was written since the record was closed, or can still be
        // written to without a new one.
        let keep = stamp.lasts()
            && stamp.usn == closed
            && file_stamp(file) == Some(stamp)
            && no_writer(file);
        let now = (self.now)();
        let wall = now_timestamp().0;
        self.cache.examined(key, stamp, facts, now, wall, keep);
    }

    /// Reads one file of a check, whatever is remembered of it. What cannot be read is counted
    /// and sends nothing: it must not take the place of what is known. Network paths are never
    /// opened.
    fn check(
        &mut self,
        path: String,
        run: &CheckRun,
        urgent: &mut dyn FnMut() -> Option<FactsJob>,
    ) {
        let Ok(reached) = open_followed(&path, false) else {
            run.file_done(false);
            return;
        };
        let key = path.to_ascii_lowercase();
        let file = literal(&reached.path);
        let closed = close_record(&file);
        let stamp = file_stamp(&file);
        let stopping = self.stopping;
        let left = || stopping.load(Ordering::Acquire) || run.is_cancelled();
        let mut give_up = || {
            while !left()
                && let Some(job) = urgent()
            {
                self.examine(job, &mut || None);
            }
            left()
        };
        let Some(raw) = file_facts_unless(&file, &mut give_up) else {
            return;
        };
        if !still_the_file(&reached.file, &file, stamp) {
            self.retries.add(&path, (self.now)());
            run.file_done(false);
            return;
        }
        let mut examined = false;
        if raw.sha256.is_some() {
            self.progress.examined.fetch_add(1, Ordering::AcqRel);
            let real = real_path_of(&reached, &path);
            let mut facts = to_file_facts(event_path(path), raw);
            facts.real_path = real;
            let event = Event {
                at: now_timestamp(),
                kind: EventKind::FileFacts {
                    facts: facts.clone(),
                },
            };
            if self.outbox.send_waiting(event, run.cancelled()) {
                // A signature that cannot be told leaves the file unexamined.
                examined = facts.signature.is_some();
                if let Some(stamp) = stamp {
                    self.remember(key, &file, (stamp, closed), facts);
                }
            }
        }
        run.file_done(examined);
    }
}

/// Whether the name `path` still tells the file that is held, whatever was written to it.
#[cfg(windows)]
fn same_identity(held: &File, path: &Path) -> bool {
    let id = |stamp: Option<FileStamp>| stamp.and_then(|stamp| stamp.id);
    id(stamp_of(held)) == id(file_stamp(path))
}

/// Whether what was read by the name `path`, as `stamp` told it, is the file that is held, and
/// the name still tells the same of it.
#[cfg(windows)]
fn still_the_file(held: &File, path: &Path, stamp: Option<FileStamp>) -> bool {
    let id = stamp.and_then(|stamp| stamp.id);
    (stamp.is_none() || id == stamp_of(held).and_then(|held| held.id)) && file_stamp(path) == stamp
}

#[cfg(test)]
mod tests {
    use tripwarden_core::WinPath;

    use super::*;

    fn facts() -> FileFacts {
        FileFacts {
            real_path: None,
            path: WinPath::new(r"C:\a.exe"),
            sha256: None,
            signature: None,
            from_internet: Some(false),
            hidden: Some(false),
            unexamined: None,
        }
    }

    #[test]
    fn facts_whose_stamp_cannot_tell_a_rewrite_are_not_reused() {
        // As on a disk without a change journal.
        let stamp = FileStamp {
            usn: None,
            ..lasting(3)
        };
        let start = Instant::now();
        let mut cache = FactsCache::default();
        cache.examined("a".to_owned(), stamp, facts(), start, 0, false);
        for later in [Duration::ZERO, RESEND_AFTER] {
            let known = cache.lookup("a", Some(stamp), start + later, false);
            assert_eq!(known, Lookup::Examine);
        }
    }

    #[test]
    fn resends_after_an_hour_and_examines_a_changed_file_at_once() {
        let stamp = lasting(3);
        let changed = FileStamp { size: 4, ..stamp };
        let start = Instant::now();
        let mut cache = FactsCache::default();
        assert_eq!(
            cache.lookup("a", Some(stamp), start, false),
            Lookup::Examine
        );
        cache.examined("a".to_owned(), stamp, facts(), start, 0, true);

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
        cache.resent("a", facts(), hour);
        assert_eq!(cache.lookup("a", Some(stamp), hour, false), Lookup::Fresh);
    }

    fn lasting(size: u64) -> FileStamp {
        FileStamp {
            size,
            modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(size)),
            id: Some((1, [2; 16])),
            changed: Some(3),
            usn: Some(4),
        }
    }

    fn of(path: &str) -> FileFacts {
        FileFacts {
            path: WinPath::new(path),
            ..facts()
        }
    }

    fn put(cache: &mut FactsCache, path: &str, read: i64, keep: bool) {
        let key = path.to_ascii_lowercase();
        cache.examined(key, lasting(1), of(path), Instant::now(), read, keep);
    }

    fn known(cache: &FactsCache, path: &str) -> bool {
        let key = path.to_ascii_lowercase();
        cache.lookup(&key, Some(lasting(1)), Instant::now(), true) != Lookup::Examine
    }

    #[test]
    fn the_cache_file_brings_back_what_lasts() {
        let mut cache = FactsCache::default();
        put(&mut cache, r"C:\Kept.exe", 7, true);
        put(&mut cache, r"C:\passing.exe", 7, false);
        let long = format!(r"C:\{}.exe", "x".repeat(MAX_ENTRY_BYTES));
        put(&mut cache, &long, 7, true);

        let dir = std::env::temp_dir().join(format!("tripwarden-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let file = dir.join("facts.cache");
        cache.save(&file).expect("save");
        let back = FactsCache::load(&file);
        assert!(known(&back, r"C:\kept.exe"));
        assert!(!known(&back, r"C:\passing.exe"));
        assert!(!known(&back, &long));
        // Sent in no run yet: even a started program gets them.
        let key = r"c:\kept.exe";
        assert_eq!(
            back.lookup(key, Some(lasting(1)), Instant::now(), false),
            Lookup::Resend(of(r"C:\Kept.exe"))
        );
        // A later journal number is another file.
        let written = FileStamp {
            usn: Some(5),
            ..lasting(1)
        };
        assert_eq!(
            back.lookup(key, Some(written), Instant::now(), false),
            Lookup::Examine
        );

        // Nothing changed: the file is left alone.
        std::fs::remove_file(&file).expect("remove");
        FactsCache::default().save(&file).expect("nothing to save");
        assert!(!file.exists());
        std::fs::remove_dir_all(&dir).expect("remove folder");
    }

    #[test]
    fn a_wrong_cache_file_is_ignored_as_a_whole() {
        let mut cache = FactsCache::default();
        put(&mut cache, r"C:\a.exe", 7, true);
        put(&mut cache, r"C:\b.exe", 7, true);
        let good = cache.to_bytes();
        assert_eq!(FactsCache::from_bytes(&good).files.len(), 2);

        let text = String::from_utf8(good.clone()).expect("text");
        let damaged = text.replacen("a.exe", "c.exe", 1);
        let newer = text.replacen(CACHE_HEADER, "tripwarden-facts 4", 1);
        let truncated = &good[..good.len() - 5];
        let second = good.len() - text.lines().last().expect("a line").len() - 1;
        let foreign = b"{\"something\": \"else\"}\n";
        let huge = vec![b'x'; MAX_CACHE_BYTES + 1];
        for wrong in [
            damaged.as_bytes(),
            newer.as_bytes(),
            truncated,
            &good[..second],
            foreign,
            &huge,
            b"",
        ] {
            assert_eq!(FactsCache::from_bytes(wrong).files.len(), 0);
        }
    }

    #[test]
    fn the_least_recently_used_leave_first() {
        let mut cache = FactsCache::default();
        for n in 0..CACHE_CAPACITY {
            put(&mut cache, &n.to_string(), 0, true);
        }
        cache.resent("0", of("0"), Instant::now());
        put(&mut cache, "more", 0, true);
        assert_eq!(cache.files.len(), CACHE_CAPACITY);
        assert!(known(&cache, "0") && known(&cache, "more") && known(&cache, "2"));
        assert!(!known(&cache, "1"));
    }

    #[test]
    fn old_facts_that_are_still_used_are_given_out_once() {
        let day = 24 * 60 * 60 * 1000;
        let wall = 100 * day;
        let mut earlier = FactsCache::default();
        for (path, read) in [
            ("unused", 0),
            ("old", wall - 40 * day),
            ("older", wall - 50 * day),
            ("recent", wall - 29 * day),
            ("ahead", wall + 40 * day),
        ] {
            put(&mut earlier, path, read, true);
        }
        let mut cache = FactsCache::from_bytes(&earlier.to_bytes());
        assert_eq!(cache.stale(wall), None, "nothing was used yet");
        for path in ["old", "older", "recent", "ahead"] {
            cache.resent(path, of(path), Instant::now());
        }
        let due: Vec<String> = std::iter::from_fn(|| cache.stale(wall)).collect();
        assert_eq!(due, ["older", "old", "ahead"]);
    }

    #[test]
    fn the_queues_are_bounded_and_hold_each_path_once() {
        let started = |n: usize| FactsJob::Started(format!(r"C:\{n}.exe"));
        let autostart = |n: usize| FactsJob::Background(format!(r"C:\{n}.exe"));
        let mut queues = Queues::default();
        for n in 0..MAX_STARTED {
            assert_eq!(queues.push(started(n)), Pushed::Queued);
        }
        for n in 0..MAX_AUTOSTART {
            assert_eq!(queues.push(autostart(n)), Pushed::Queued);
        }
        assert_eq!(queues.push(started(MAX_STARTED)), Pushed::Full);
        assert_eq!(queues.push(autostart(MAX_AUTOSTART)), Pushed::Full);
        // Already waiting: nothing is added and nothing is lost.
        assert_eq!(queues.push(started(0)), Pushed::Waiting);
        let same = FactsJob::Background(r"c:\0.EXE".to_owned());
        assert_eq!(queues.push(same), Pushed::Waiting);
        let count = std::iter::from_fn(|| queues.pop()).count();
        assert_eq!(count, MAX_STARTED + MAX_AUTOSTART);
        let again = queues.push(started(0));
        assert_eq!(again, Pushed::Queued, "once taken it can be queued again");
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
    fn programs_started_all_the_time_do_not_keep_a_check_from_ending() {
        let mut queues = Queues::default();
        queues.push(FactsJob::Check {
            files: [r"C:\c1.exe", r"C:\c2.exe"].map(String::from).into(),
            run: Arc::default(),
        });
        let mut checked = 0;
        for program in 0..100 {
            queues.push(FactsJob::Started(format!("p{program}")));
            let job = queues.pop().expect("a job");
            checked += u32::from(matches!(job, FactsJob::CheckFile(..)));
        }
        assert_eq!(checked, 2);
    }

    #[test]
    fn the_files_of_a_check_wait_for_everything_else() {
        let run = Arc::new(CheckRun::default());
        let mut queues = Queues::default();
        let files = [r"C:\c1.exe", r"C:\c2.exe"].map(String::from);
        queues.push(FactsJob::Check {
            files: files.into(),
            run: Arc::clone(&run),
        });
        queues.push(FactsJob::Background("a".to_owned()));
        queues.push(FactsJob::Started("s".to_owned()));
        assert!(matches!(queues.pop(), Some(FactsJob::Started(_))));
        assert!(matches!(queues.pop(), Some(FactsJob::Background(_))));
        assert!(matches!(queues.pop(), Some(FactsJob::CheckFile(path, _)) if path == r"C:\c1.exe"));
        run.cancel();
        assert!(queues.pop().is_none(), "a stopped check leaves no work");
        assert!(queues.is_empty());
    }

    #[test]
    fn a_held_file_is_tried_four_times_ever_later() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let none = Queues::default();
        let mut retries = Retries::default();
        retries.add("a", start);
        for (early, due) in [(4, 5), (29, 30), (89, 90), (599, 600)] {
            assert_eq!(retries.turn(at(early), &none), None, "{early}");
            assert_eq!(retries.turn(at(due), &none), Some("a".to_owned()));
            retries.still_held("a");
        }
        assert_eq!(retries.turn(at(3600), &none), None);
        assert!(retries.held.is_empty());
    }

    #[test]
    fn the_held_files_are_bounded_and_kept_once() {
        let start = Instant::now();
        let mut retries = Retries::default();
        for n in 0..MAX_HELD + 1 {
            retries.add(&format!("f{n}"), start);
        }
        retries.add("F0", start + Duration::from_secs(1));
        assert_eq!(retries.held.len(), MAX_HELD);
        let newest = format!("f{MAX_HELD}");
        assert!(retries.held.iter().all(|held| held.path != newest));
        retries.forget("F0");
        assert_eq!(retries.held.len(), MAX_HELD - 1);
    }

    #[test]
    fn a_missing_file_is_looked_for_again_and_told_the_last_time() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let none = Queues::default();
        let mut retries = Retries::default();
        // Every time a program of it starts, or somebody asks for it, it is told.
        assert!(retries.missing("a", start, false));
        assert!(retries.missing("A", at(4), false));
        for (due, told) in [(5, false), (30, false), (90, false), (600, true)] {
            assert_eq!(retries.turn(at(due - 1), &none), None, "{due}");
            assert_eq!(retries.turn(at(due), &none), Some("a".to_owned()));
            assert_eq!(retries.missing("a", at(due), true), told, "{due}");
        }
        assert!(retries.held.is_empty());

        // It was held, and is gone at the next try: that is news, and it is waited for anew.
        retries.add("b", start);
        assert!(!retries.came_back("b"));
        assert!(retries.missing("b", at(5), true));
        assert_eq!(retries.turn(at(9), &none), None);
        assert_eq!(retries.turn(at(10), &none), Some("b".to_owned()));
        // It is there again: whatever is found is told, once.
        assert!(retries.came_back("B"));
        assert!(retries.held.is_empty() && !retries.came_back("b"));
    }

    #[test]
    fn missing_files_leave_the_held_ones_their_places() {
        let start = Instant::now();
        let mut retries = Retries::default();
        for n in 0..1_000 {
            // Told all the same: only nobody looks for the others again.
            assert!(retries.missing(&format!("m{n}"), start, false));
        }
        assert_eq!(retries.held.len(), MAX_MISSING);
        for n in 0..1_000 {
            retries.add(&format!("h{n}"), start);
        }
        assert_eq!(retries.held.len(), MAX_MISSING + MAX_HELD);
        retries.forget("m0");
        retries.add("h2000", start);
        assert_eq!(retries.held.len(), MAX_MISSING + MAX_HELD - 1);
    }

    #[test]
    fn a_retry_waits_for_started_programs_and_leaves_room_for_the_rest() {
        let start = Instant::now();
        let later = start + RETRY_AFTER[0];
        let mut retries = Retries::default();
        retries.add("a", start);
        retries.add("b", start);
        let mut queues = Queues::default();
        queues.push(FactsJob::Started("s".to_owned()));
        assert_eq!(retries.turn(later, &queues), None);
        queues.pop();
        queues.push(FactsJob::Background("c".to_owned()));
        assert_eq!(retries.turn(later, &queues), Some("a".to_owned()));
        retries.still_held("a");
        assert_eq!(retries.turn(later, &queues), None, "another job first");
        assert_eq!(retries.turn(later, &queues), Some("b".to_owned()));
        retries.still_held("b");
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
        use std::os::windows::io::AsRawHandle;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;
        use std::thread;

        use windows_sys::Win32::Storage::FileSystem::{
            FILE_BASIC_INFO, FileBasicInfo, SetFileInformationByHandle,
        };

        use super::*;
        use crate::check::Listed;

        fn temp(name: &str) -> std::path::PathBuf {
            std::env::temp_dir().join(format!("tripwarden-{name}-{}.bin", std::process::id()))
        }

        fn facts_of(event: Event) -> FileFacts {
            match event.kind {
                EventKind::FileFacts { facts } => facts,
                other => panic!("expected FileFacts, got {other:?}"),
            }
        }

        fn work(rx: Receiver<FactsJob>, outbox: &Outbox, stopping: bool) {
            let stopping = AtomicBool::new(stopping);
            let progress = Progress::default();
            run(rx, outbox, Instant::now, &stopping, None, &progress);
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
            work(facts_rx, &outbox, false);
            drop(outbox);
            writer_rx.iter().collect()
        }

        #[test]
        fn a_check_reads_again_what_the_cache_knows_and_counts_what_it_cannot() {
            let path = temp("check-read");
            std::fs::write(&path, b"content").expect("write");
            let known = path.to_string_lossy().into_owned();
            let gone = temp("check-gone").to_string_lossy().into_owned();
            let run_ = Arc::new(CheckRun::default());
            run_.listed(Listed {
                files: 3,
                ..Listed::default()
            });

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            facts_tx
                .send(FactsJob::Started(known.clone()))
                .expect("send");
            facts_tx
                .send(FactsJob::Check {
                    files: [known, gone, r"\\server\share\a.exe".to_owned()].into(),
                    run: Arc::clone(&run_),
                })
                .expect("send");
            drop(facts_tx);
            let outbox = Outbox::new(writer_tx);
            let progress = Progress::default();
            let stopping = AtomicBool::new(false);
            run(facts_rx, &outbox, Instant::now, &stopping, None, &progress);
            drop(outbox);
            let _ = std::fs::remove_file(&path);

            // The file is read for the program that started and again for the check.
            assert_eq!(progress.counts().examined, 2);
            assert_eq!(progress.counts().cached, 0);
            let sent: Vec<FileFacts> = writer_rx.iter().map(facts_of).collect();
            assert_eq!(sent.len(), 2, "unknown facts replace nothing");
            assert_eq!(sent[0], sent[1]);
            let report = run_.report();
            assert_eq!(report.counts.files, 1);
            assert_eq!(report.counts.files_unread, 2);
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
                let progress = Progress::default();
                let stopping = AtomicBool::new(false);
                run(facts_rx, &worker_outbox, now, &stopping, None, &progress);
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

        /// Writes `content` over the start of the file and then sets all its times, as any
        /// program that may write it can.
        fn overwrite(path: &std::path::Path, content: &[u8], times: &FILE_BASIC_INFO) {
            let mut file = std::fs::File::options()
                .write(true)
                .open(path)
                .expect("open to write");
            file.write_all(content).expect("write");
            // SAFETY: the handle is open and the structure has the size passed.
            let set = unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileBasicInfo,
                    std::ptr::from_ref(times).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                )
            };
            assert_ne!(set, 0);
        }

        #[test]
        fn a_rewrite_while_another_handle_stays_open_is_seen() {
            let path = temp("held-open");
            std::fs::write(&path, b"0000000000000").expect("create");
            let times = FILE_BASIC_INFO {
                CreationTime: 132_000_000_000_000_000,
                LastAccessTime: 132_000_000_000_000_000,
                LastWriteTime: 132_000_000_000_000_000,
                ChangeTime: 132_000_000_000_000_000,
                FileAttributes: 0,
            };
            // It only reads: the journal adds no record for a reason already noted until
            // every handle is closed.
            let holder = std::fs::File::open(&path).expect("hold");
            overwrite(&path, b"first version", &times);

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Arc::new(Outbox::new(writer_tx));
            let worker_outbox = Arc::clone(&outbox);
            let later = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&later);
            let start = Instant::now();
            let handle = thread::spawn(move || {
                let now = || start + Duration::from_secs(clock.load(Ordering::SeqCst));
                let progress = Progress::default();
                let stopping = AtomicBool::new(false);
                run(facts_rx, &worker_outbox, now, &stopping, None, &progress);
            });
            let job = FactsJob::Started(path.to_string_lossy().into_owned());
            facts_tx.send(job).expect("send");
            let first = facts_of(writer_rx.recv().expect("facts"));

            overwrite(&path, b"other version", &times);
            later.store(3600, Ordering::SeqCst);
            let job = FactsJob::Started(path.to_string_lossy().into_owned());
            facts_tx.send(job).expect("send");
            let second = facts_of(writer_rx.recv().expect("facts"));

            drop(facts_tx);
            handle.join().expect("join");
            drop(holder);
            std::fs::remove_file(&path).expect("remove");
            assert_ne!(first.sha256, second.sha256);
        }

        #[test]
        fn a_started_program_does_not_wait_for_a_large_target() {
            let large = temp("large-target");
            let small = temp("small-program");
            crate::file_facts::sparse(&large, 500 << 20);
            std::fs::write(&small, b"small").expect("write");
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Arc::new(Outbox::new(writer_tx));
            let worker_outbox = Arc::clone(&outbox);
            let handle = thread::spawn(move || work(facts_rx, &worker_outbox, false));
            let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
            facts_tx
                .send(FactsJob::Background(text(&large)))
                .expect("send");
            thread::sleep(Duration::from_millis(100));
            facts_tx
                .send(FactsJob::Started(text(&small)))
                .expect("send");
            let first = facts_of(writer_rx.recv().expect("facts"));
            let second = facts_of(writer_rx.recv().expect("facts"));
            drop(facts_tx);
            handle.join().expect("join");
            std::fs::remove_file(&large).expect("remove");
            std::fs::remove_file(&small).expect("remove");
            assert!(first.path.text.ends_with(&text(&small)), "{first:?}");
            assert!(second.sha256.is_some());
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
            work(facts_rx, &Outbox::new(writer_tx), false);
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
        fn a_held_file_is_read_again_until_it_can_be() {
            use std::os::windows::fs::OpenOptionsExt;

            let paths = ["held-free", "held-gone"].map(|name| {
                let path = temp(name);
                std::fs::write(&path, name).expect("write file");
                path
            });
            let locks = paths.each_ref().map(|path| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0)
                    .open(path)
                    .expect("lock file")
            });

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let later = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&later);
            let progress = Arc::new(Progress::default());
            let worker_progress = Arc::clone(&progress);
            let start = Instant::now();
            let handle = thread::spawn(move || {
                let now = || start + Duration::from_secs(clock.load(Ordering::SeqCst));
                let stopping = AtomicBool::new(false);
                let outbox = Outbox::new(writer_tx);
                run(facts_rx, &outbox, now, &stopping, None, &worker_progress);
            });
            let next = || {
                let event = writer_rx.recv_timeout(Duration::from_secs(10));
                facts_of(event.expect("facts"))
            };
            let sender = FactsSender {
                tx: facts_tx,
                progress: Arc::clone(&progress),
            };
            let text = paths.each_ref().map(|p| p.to_string_lossy().into_owned());
            sender
                .try_send(FactsJob::Started(text[0].clone()))
                .expect("send");
            sender
                .try_send(FactsJob::Background(text[1].clone()))
                .expect("send");
            for _ in 0..2 {
                assert_eq!(next().unexamined, Some(Unexamined::Held));
            }

            // Still held at the first retry: nothing new to say.
            later.store(5, Ordering::SeqCst);
            assert!(writer_rx.recv_timeout(IDLE_TICK * 2).is_err());
            assert_eq!(progress.counts().waiting, 0);

            let [free, gone] = locks;
            drop(free);
            drop(gone);
            std::fs::remove_file(&paths[1]).expect("remove");
            later.store(30, Ordering::SeqCst);
            let mut sent = [next(), next()];
            sent.sort_by_key(|facts| facts.sha256.is_none());
            assert!(sent[0].path.text.ends_with(&text[0]));
            assert!(sent[0].sha256.is_some());
            assert_eq!(sent[0].unexamined, None);
            // Gone meanwhile: the reason no longer stands.
            assert_eq!((sent[1].sha256, sent[1].unexamined), (None, None));

            // One is forgotten, and the other is told once more when it is still not there.
            later.store(600 + 30, Ordering::SeqCst);
            let last = next();
            assert!(last.path.text.ends_with(&text[1]));
            assert_eq!((last.sha256, last.unexamined), (None, None));
            later.store(3600, Ordering::SeqCst);
            assert!(writer_rx.recv_timeout(IDLE_TICK * 2).is_err());
            drop(sender);
            handle.join().expect("join");
            std::fs::remove_file(&paths[0]).expect("remove");
            assert_eq!(progress.counts().waiting, 0);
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
            work(facts_rx, &outbox, false);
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
            work(facts_rx, &Outbox::new(writer_tx), false);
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
            work(facts_rx, &Outbox::new(writer_tx), false);
            let first = facts_of(writer_rx.recv().expect("receive FileFacts"));
            for path in paths {
                let _ = std::fs::remove_file(path);
            }
            assert!(first.path.text.ends_with(&high));
        }

        #[test]
        fn a_stop_leaves_the_autostart_targets_for_the_next_run() {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let progress = Arc::new(Progress::default());
            let sender = FactsSender {
                tx: facts_tx,
                progress: Arc::clone(&progress),
            };
            for path in [r"C:\a.exe", r"C:\b.exe"] {
                sender
                    .try_send(FactsJob::Background(path.to_owned()))
                    .expect("queue path");
            }
            drop(sender);
            let outbox = Outbox::new(writer_tx);
            let stopping = AtomicBool::new(true);
            run(facts_rx, &outbox, Instant::now, &stopping, None, &progress);
            assert_eq!(outbox.lost(), 0);
            assert_eq!(progress.counts().waiting, 2);
            outbox.close(0);
            assert_eq!(writer_rx.iter().count(), 0);
        }

        #[test]
        fn a_target_waiting_twice_is_waited_for_once() {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, _writer_rx) = mpsc::sync_channel(8);
            let progress = Arc::new(Progress::default());
            let sender = FactsSender {
                tx: facts_tx,
                progress: Arc::clone(&progress),
            };
            for _ in 0..2 {
                let job = FactsJob::Background(r"\\server\a.exe".to_owned());
                sender.try_send(job).expect("queue path");
            }
            assert_eq!(progress.counts().waiting, 2);
            drop(sender);
            let outbox = Outbox::new(writer_tx);
            let stopping = AtomicBool::new(false);
            run(facts_rx, &outbox, Instant::now, &stopping, None, &progress);
            assert_eq!(progress.counts().waiting, 0);
        }

        /// The facts and counts of one run over `paths` with the cache in `file`.
        fn run_with(file: &std::path::Path, paths: &[&String]) -> (Vec<FileFacts>, FactsCounts) {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for path in paths {
                facts_tx
                    .send(FactsJob::Background((*path).clone()))
                    .expect("queue path");
            }
            drop(facts_tx);
            let progress = Progress::default();
            let stopping = AtomicBool::new(false);
            let outbox = Outbox::new(writer_tx);
            run(
                facts_rx,
                &outbox,
                Instant::now,
                &stopping,
                Some(file),
                &progress,
            );
            drop(outbox);
            (writer_rx.iter().map(facts_of).collect(), progress.counts())
        }

        #[test]
        fn a_later_run_reads_only_the_files_that_changed() {
            let path = temp("later-run");
            let cache = temp("later-run-cache");
            let _ = std::fs::remove_file(&cache);
            std::fs::write(&path, b"first version").expect("write file");
            let text = path.to_string_lossy().into_owned();

            let (first, counts) = run_with(&cache, &[&text]);
            assert_eq!((counts.examined, counts.cached), (1, 0));
            let (second, counts) = run_with(&cache, &[&text]);
            assert_eq!((counts.examined, counts.cached), (0, 1));
            assert_eq!(second, first);

            // Same size and date; only the journal knows.
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .expect("modification time");
            std::fs::write(&path, b"other version").expect("rewrite file");
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_modified(modified))
                .expect("restore modification time");
            let (third, counts) = run_with(&cache, &[&text]);
            assert_eq!((counts.examined, counts.cached), (1, 0));
            assert_ne!(third[0].sha256, first[0].sha256);

            // A file that someone can still write to is not kept.
            let writer = std::fs::File::options()
                .append(true)
                .open(&path)
                .expect("open to write");
            std::fs::remove_file(&cache).expect("remove cache");
            run_with(&cache, &[&text]);
            drop(writer);
            let (_, counts) = run_with(&cache, &[&text]);
            assert_eq!(counts.examined, 1);

            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&cache);
        }

        #[test]
        fn old_facts_are_sent_from_the_cache_and_then_read_again() {
            let path = temp("refresh");
            let cache = temp("refresh-cache");
            let _ = std::fs::remove_file(&cache);
            std::fs::write(&path, b"content").expect("write file");
            let text = path.to_string_lossy().into_owned();
            run_with(&cache, &[&text]);
            // As if it had been read long ago.
            let mut old = FactsCache::load(&cache);
            for sent in old.files.values_mut() {
                sent.read = 0;
            }
            old.changed = true;
            old.save(&cache).expect("save");

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let later = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&later);
            let file = cache.clone();
            let handle = thread::spawn(move || {
                let start = Instant::now();
                let now = || start + Duration::from_secs(clock.load(Ordering::SeqCst));
                let progress = Progress::default();
                let stopping = AtomicBool::new(false);
                let outbox = Outbox::new(writer_tx);
                run(facts_rx, &outbox, now, &stopping, Some(&file), &progress);
                progress.counts()
            });
            facts_tx
                .send(FactsJob::Background(text))
                .expect("queue path");
            let first = facts_of(writer_rx.recv().expect("facts from the cache"));
            later.store(60, Ordering::SeqCst);
            let again = facts_of(
                writer_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("facts read again"),
            );
            assert_eq!(again, first);
            drop(facts_tx);
            let counts = handle.join().expect("join");
            assert_eq!((counts.examined, counts.cached), (1, 1));
            let read = FactsCache::load(&cache)
                .files
                .values()
                .map(|sent| sent.read)
                .next();
            assert!(read > Some(0));

            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&cache);
        }

        #[test]
        fn a_stop_leaves_the_file_being_read() {
            let path = temp("big");
            let file = std::fs::File::create(&path).expect("create");
            file.set_len(512 << 20).expect("the largest file read");
            drop(file);
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let progress = Arc::new(Progress::default());
            let sender = FactsSender {
                tx: facts_tx,
                progress: Arc::clone(&progress),
            };
            sender
                .try_send(FactsJob::Background(path.to_string_lossy().into_owned()))
                .expect("queue path");
            let stopping = Arc::new(AtomicBool::new(false));
            let (stop, counts) = (Arc::clone(&stopping), Arc::clone(&progress));
            let handle = thread::spawn(move || {
                let outbox = Outbox::new(writer_tx);
                run(facts_rx, &outbox, Instant::now, &stop, None, &counts);
                outbox.lost()
            });
            thread::sleep(Duration::from_millis(100));
            stopping.store(true, Ordering::Release);
            drop(sender);
            assert_eq!(handle.join().expect("join"), 0);
            let _ = std::fs::remove_file(path);
            // No clock: the thread may run late on a busy PC. That nothing more is read once
            // given up is for `file_facts` to show; here, that the stop gives it up.
            assert_eq!(progress.counts().waiting, 1);
            assert_eq!(writer_rx.iter().count(), 0);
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
        fn what_cannot_be_looked_at_is_not_told_as_missing() {
            let gone = temp("told-gone").to_string_lossy().into_owned();
            let events = facts_events(&[r"\\server\share\a.exe".to_owned(), gone]);
            let why: Vec<_> = events
                .into_iter()
                .map(|event| facts_of(event).unexamined)
                .collect();
            assert_eq!(why, [Some(Unexamined::Unreadable), None]);
        }

        #[test]
        fn a_file_put_back_after_it_was_missed_is_told() {
            let path = temp("put-back");
            let text = path.to_string_lossy().into_owned();
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let mut worker = Worker {
                cache: FactsCache::default(),
                outbox: &outbox,
                now: Instant::now,
                stopping: &stopping,
                progress: &progress,
                close_by: OnceCell::new(),
                retries: Retries::default(),
            };
            worker.examine(FactsJob::Background(text.clone()), &mut || None);
            // Still missing: not a word.
            worker.examine(FactsJob::Retry(text.clone()), &mut || None);
            std::fs::write(&path, b"back").expect("write");
            worker.examine(FactsJob::Retry(text), &mut || None);
            let waiting = worker.retries.held.len();
            let _ = std::fs::remove_file(&path);
            drop(worker);
            drop(outbox);
            let told = writer_rx.iter().map(|event| facts_of(event).sha256);
            let told: Vec<bool> = told.map(|content| content.is_some()).collect();
            assert_eq!((told, waiting), (vec![false, true], 0));
        }

        /// A worker with nothing remembered, for one test.
        fn idle<'a>(
            outbox: &'a Outbox,
            stopping: &'a AtomicBool,
            progress: &'a Progress,
        ) -> Worker<'a, fn() -> Instant> {
            Worker {
                cache: FactsCache::default(),
                outbox,
                now: Instant::now,
                stopping,
                progress,
                close_by: OnceCell::new(),
                retries: Retries::default(),
            }
        }

        #[test]
        fn a_known_file_whose_folder_comes_back_is_told_when_it_starts_again() {
            let (folder, aside) = (temp("folder-back"), temp("folder-aside"));
            std::fs::create_dir(&folder).expect("folder");
            std::fs::write(folder.join("a.exe"), b"content").expect("write");
            let text = folder.join("a.exe").to_string_lossy().into_owned();
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let mut worker = idle(&outbox, &stopping, &progress);
            // The file itself does not change: its stamp stays the one remembered.
            worker.examine(FactsJob::Started(text.clone()), &mut || None);
            std::fs::rename(&folder, &aside).expect("away");
            worker.examine(FactsJob::Started(text.clone()), &mut || None);
            std::fs::rename(&aside, &folder).expect("back");
            worker.examine(FactsJob::Started(text), &mut || None);
            let _ = std::fs::remove_dir_all(&folder);
            drop(worker);
            drop(outbox);
            let told = writer_rx.iter().map(|event| facts_of(event).sha256);
            let told: Vec<bool> = told.map(|content| content.is_some()).collect();
            assert_eq!(told, [true, false, true]);
        }

        #[test]
        fn a_file_found_again_is_not_counted_as_a_waiting_job() {
            let path = temp("not-counted");
            let text = path.to_string_lossy().into_owned();
            let (writer_tx, _writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            // One is the job below, the other is still in the queue.
            progress.waiting.store(2, Ordering::SeqCst);
            let mut worker = idle(&outbox, &stopping, &progress);
            worker.examine(FactsJob::Background(text.clone()), &mut || None);
            std::fs::write(&path, b"back").expect("write");
            worker.examine(FactsJob::Retry(text), &mut || None);
            let _ = std::fs::remove_file(&path);
            assert_eq!(progress.waiting.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn refreshing_a_missing_file_keeps_its_place_among_those_to_look_for() {
            let text = temp("refreshed").to_string_lossy().into_owned();
            let (writer_tx, _writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let mut worker = idle(&outbox, &stopping, &progress);
            worker.examine(FactsJob::Background(text.clone()), &mut || None);
            worker.examine(FactsJob::Refresh(text), &mut || None);
            assert_eq!(worker.retries.held.len(), 1);
        }

        #[test]
        fn another_file_put_at_the_path_is_told() {
            let path = temp("same-held");
            let moved = temp("same-moved");
            std::fs::write(&path, b"first").expect("write");
            let held = File::open(&path).expect("open");
            let stamp = file_stamp(&path);
            assert!(still_the_file(&held, &path, stamp));
            std::fs::rename(&path, &moved).expect("move");
            std::fs::write(&path, b"second").expect("write");
            let kept = still_the_file(&held, &path, stamp);
            // Also when the other was already there as the stamp was taken.
            let late = still_the_file(&held, &path, file_stamp(&path));
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&moved);
            assert!(!kept && !late);
        }

        #[test]
        fn a_file_on_a_drive_that_is_not_there_is_a_missing_one() {
            let free = (b'D'..=b'Z')
                .map(|letter| format!(r"{}:\", char::from(letter)))
                .find(|root| !std::path::Path::new(root).exists())
                .expect("a free letter");
            let events = facts_events(&[format!("{free}a.exe")]);
            let why: Vec<_> = events
                .into_iter()
                .map(|event| facts_of(event).unexamined)
                .collect();
            assert_eq!(why, [None]);
        }

        #[test]
        fn a_file_behind_a_link_that_is_refused_is_unreadable() {
            // Two that lead to each other: every PC can make them.
            let links = [temp("refused-link"), temp("refused-back")];
            for (link, target) in [(&links[0], &links[1]), (&links[1], &links[0])] {
                let made = std::process::Command::new("cmd")
                    .args(["/c", "mklink", "/J"])
                    .args([link, target])
                    .output()
                    .expect("mklink");
                assert!(made.status.success(), "{made:?}");
            }
            let through = links[0].join("a.exe").to_string_lossy().into_owned();
            let events = facts_events(&[through]);
            for link in &links {
                std::fs::remove_dir(link).expect("remove the link");
            }
            let why: Vec<_> = events
                .into_iter()
                .map(|event| facts_of(event).unexamined)
                .collect();
            assert_eq!(why, [Some(Unexamined::Unreadable)]);
        }

        /// What a worker sends for `jobs`, while `meanwhile` acts once as each file is read.
        fn sent_while(jobs: Vec<FactsJob>, mut meanwhile: impl FnMut()) -> Vec<FileFacts> {
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let mut worker = Worker {
                cache: FactsCache::default(),
                outbox: &outbox,
                now: Instant::now,
                stopping: &stopping,
                progress: &progress,
                close_by: OnceCell::new(),
                retries: Retries::default(),
            };
            for job in jobs {
                let mut acted = false;
                worker.examine(job, &mut || {
                    // Once only: a file that grows at every part read would have no end.
                    if !std::mem::replace(&mut acted, true) {
                        meanwhile();
                    }
                    None
                });
            }
            drop(outbox);
            writer_rx.iter().map(facts_of).collect()
        }

        /// A new folder of the test, by its long name: the temporary folder may have a short one,
        /// and Windows only tells the long name of what exists.
        fn long_root(name: &str) -> String {
            let root = temp(name).to_string_lossy().into_owned();
            std::fs::create_dir_all(&root).expect("folder");
            crate::file_facts::long_path(root)
        }

        #[test]
        fn where_a_file_is_behind_a_link_is_told_again_when_that_changes() {
            let root = long_root("behind-a-link");
            let folder = |name: &str| {
                let folder = format!(r"{root}\{name}");
                std::fs::create_dir_all(&folder).expect("folder");
                folder
            };
            let link = format!(r"{root}\link");
            let point_at = |target: &str| {
                let _ = std::fs::remove_dir(&link);
                let made = std::process::Command::new("cmd")
                    .args(["/d", "/c", "mklink", "/J", &link, target])
                    .output()
                    .expect("mklink");
                assert!(made.status.success(), "{made:?}");
            };
            let first = folder("first");
            std::fs::write(format!(r"{first}\tool.exe"), b"one").expect("write");
            point_at(&first);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let (start, later) = (Instant::now(), std::cell::Cell::new(0));
            let day = Duration::from_secs(24 * 60 * 60);
            let mut worker = Worker {
                cache: FactsCache::default(),
                outbox: &outbox,
                now: || start + day * later.get(),
                stopping: &stopping,
                progress: &progress,
                close_by: OnceCell::new(),
                retries: Retries::default(),
            };
            let told = format!(r"{link}\tool.exe");
            let mut read = || {
                later.set(later.get() + 1);
                worker.examine(FactsJob::Background(told.clone()), &mut || None);
            };
            read();
            // The folder above is renamed: the file and its stamp are the same.
            let second = format!(r"{root}\second");
            std::fs::rename(&first, &second).expect("rename");
            point_at(&second);
            read();
            assert_eq!(progress.cached.load(Ordering::Acquire), 1, "sent again");
            // The link leads to another file.
            let third = folder("third");
            std::fs::write(format!(r"{third}\tool.exe"), b"two").expect("write");
            point_at(&third);
            read();
            drop(outbox);
            let sent: Vec<_> = writer_rx
                .iter()
                .map(|event| {
                    let facts = facts_of(event);
                    assert_eq!(facts.path.text, told);
                    facts.real_path.map(|real| real.text.to_ascii_lowercase())
                })
                .collect();
            std::fs::remove_dir(&link).expect("remove the link");
            std::fs::remove_dir_all(&root).expect("remove the folders");
            let expected = [first, second, third]
                .map(|folder| Some(format!(r"{folder}\tool.exe").to_ascii_lowercase()));
            assert_eq!(sent, expected);
        }

        /// A folder of the test with a junction `link` to its folder `folder`.
        fn linked(name: &str) -> (String, String, String) {
            let root = long_root(name);
            let (folder, link) = (format!(r"{root}\folder"), format!(r"{root}\link"));
            std::fs::create_dir_all(&folder).expect("folder");
            let made = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J", &link, &folder])
                .output()
                .expect("mklink");
            assert!(made.status.success(), "{made:?}");
            (root, folder, link)
        }

        fn unlink(root: &str) {
            std::fs::remove_dir(format!(r"{root}\link")).expect("remove the link");
            std::fs::remove_dir_all(root).expect("remove the folders");
        }

        fn places(sent: Vec<FileFacts>) -> Vec<Option<String>> {
            let real = sent.into_iter().map(|facts| facts.real_path);
            real.map(|real| real.map(|real| real.text.to_ascii_lowercase()))
                .collect()
        }

        #[test]
        fn a_stream_is_where_its_file_is_with_the_name_of_the_stream() {
            let (root, folder, link) = linked("stream");
            std::fs::write(format!(r"{folder}\data.txt"), b"host").expect("write");
            let direct = format!(r"{folder}\data.txt:evil.exe");
            std::fs::write(&direct, b"of the stream").expect("write");
            let through = format!(r"{link}\data.txt:evil.exe");
            let jobs = [&direct, &through].map(|path| FactsJob::Background(path.clone()));
            let sent = sent_while(jobs.into(), || {});
            unlink(&root);
            assert_eq!(places(sent), [None, Some(direct.to_ascii_lowercase())]);
        }

        #[test]
        fn a_file_still_changing_behind_a_link_is_told_with_where_it_is() {
            let (root, folder, link) = linked("changing-behind");
            let file = format!(r"{folder}\a.txt");
            std::fs::write(&file, b"content").expect("write");
            let name = format!(r"{link}\a.txt");
            let mut jobs = vec![FactsJob::Background(name.clone())];
            jobs.extend(RETRY_AFTER.map(|_| FactsJob::Retry(name.clone())));
            let sent = sent_while(jobs, || {
                let mut held = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&file)
                    .expect("open");
                held.write_all(b".").expect("write");
            });
            unlink(&root);
            assert_eq!(places(sent), [Some(file.to_ascii_lowercase())]);
        }

        #[test]
        fn facts_are_not_sent_again_for_a_file_swapped_as_it_is_looked_up() {
            let path = temp("swapped-resend");
            let moved = temp("swapped-resend-moved");
            std::fs::write(&path, b"first").expect("write");
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let outbox = Outbox::new(writer_tx);
            let (stopping, progress) = (AtomicBool::new(false), Progress::default());
            let swap = std::cell::Cell::new(false);
            let mut worker = Worker {
                cache: FactsCache::default(),
                outbox: &outbox,
                // The time is asked for between the stamp and the lookup.
                now: || {
                    if swap.replace(false) {
                        std::fs::rename(&path, &moved).expect("move");
                        std::fs::write(&path, b"second").expect("write");
                    }
                    Instant::now()
                },
                stopping: &stopping,
                progress: &progress,
                close_by: OnceCell::new(),
                retries: Retries::default(),
            };
            let name = path.to_string_lossy().into_owned();
            worker.examine(FactsJob::Background(name.clone()), &mut || None);
            swap.set(true);
            worker.examine(FactsJob::Background(name), &mut || None);
            let swapped = !swap.get();
            drop(outbox);
            let sent = writer_rx.iter().count();
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&moved);
            assert!(swapped);
            assert_eq!(sent, 1);
        }

        #[test]
        fn what_was_read_of_another_file_is_not_told() {
            let path = temp("swapped-read");
            let moved = temp("swapped-read-moved");
            std::fs::write(&path, b"first").expect("write");
            let mut swapped = false;
            let job = FactsJob::Background(path.to_string_lossy().into_owned());
            let sent = sent_while(vec![job], || {
                if !std::mem::replace(&mut swapped, true) {
                    std::fs::rename(&path, &moved).expect("move");
                    std::fs::write(&path, b"second").expect("write");
                }
            });
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&moved);
            assert!(swapped);
            assert_eq!(sent, []);
        }

        #[test]
        fn a_file_still_changing_at_the_last_try_is_told_as_held() {
            let path = temp("changing");
            std::fs::write(&path, b"content").expect("write");
            let name = path.to_string_lossy().into_owned();
            let mut jobs = vec![FactsJob::Background(name.clone())];
            jobs.extend(RETRY_AFTER.map(|_| FactsJob::Retry(name.clone())));
            let sent = sent_while(jobs, || {
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .expect("open");
                file.write_all(b".").expect("write");
            });
            let _ = std::fs::remove_file(&path);
            let told: Vec<_> = sent
                .iter()
                .map(|facts| (facts.sha256, facts.unexamined))
                .collect();
            assert_eq!(told, [(None, Some(Unexamined::Held))]);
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
