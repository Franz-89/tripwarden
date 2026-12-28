//! Change notifications for registry keys and folders, and the merging of bursts of them.
//! Nothing is changed.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use tripwarden_core::Timestamp;

/// Changes closer than this are read together.
const QUIET: Duration = Duration::from_millis(500);
/// A source that keeps changing is still read this often.
const AT_LEAST: Duration = Duration::from_secs(5);
/// With more changed files than this, everything is read.
const MAX_FILES: usize = 1000;

/// The files that changed in a watched folder, relative to it, each with whether it appeared,
/// disappeared or was renamed. `None` when unknown: everything has to be read.
pub(crate) type Files = Option<BTreeMap<String, bool>>;

struct Pending {
    quiet: Duration,
    first: Instant,
    last: Instant,
    at: Option<Timestamp>,
    files: Files,
}

impl Pending {
    fn due_at(&self) -> Instant {
        (self.last + self.quiet).min(self.first + AT_LEAST)
    }
}

/// Merges the changes of each source until it is quiet for 500 ms, or for 5 s at most.
pub(crate) struct Debounce<K> {
    pending: BTreeMap<K, Pending>,
    /// Sources that are read only every 5 s while they change.
    seldom: BTreeSet<K>,
}

impl<K> Default for Debounce<K> {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            seldom: BTreeSet::new(),
        }
    }
}

impl<K: Ord + Copy> Debounce<K> {
    /// Reads `source` 5 s after its first change, however soon it becomes quiet: for one that
    /// changes all the time and is costly to read.
    pub(crate) fn seldom(&mut self, source: K) {
        self.seldom.insert(source);
    }

    /// A change of `source` at `at`, when known, noticed at `now`.
    pub(crate) fn push(&mut self, source: K, files: Files, at: Option<Timestamp>, now: Instant) {
        let quiet = if self.seldom.contains(&source) {
            AT_LEAST
        } else {
            QUIET
        };
        let pending = self.pending.entry(source).or_insert_with(|| Pending {
            quiet,
            first: now,
            last: now,
            at,
            files: Some(BTreeMap::new()),
        });
        pending.last = now;
        // The latest, so that whoever made any of the changes had already started.
        pending.at = pending.at.max(at);
        match (&mut pending.files, files) {
            (Some(all), Some(more)) => {
                for (name, structural) in more {
                    *all.entry(name).or_default() |= structural;
                }
                if all.len() > MAX_FILES {
                    pending.files = None;
                }
            }
            (all, _) => *all = None,
        }
    }

    /// Takes the sources to read now, each with its files and the time of its latest change.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<(K, Files, Option<Timestamp>)> {
        let due: Vec<K> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.due_at() <= now)
            .map(|(&source, _)| source)
            .collect();
        due.into_iter()
            .filter_map(|source| {
                let pending = self.pending.remove(&source)?;
                Some((source, pending.files, pending.at))
            })
            .collect()
    }

    /// Forgets the changes of `source`, which is about to be read.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn forget(&mut self, source: K) {
        self.pending.remove(&source);
    }

    pub(crate) fn next_due(&self) -> Option<Instant> {
        self.pending.values().map(Pending::due_at).min()
    }
}

/// How long before a target that cannot be watched is tried again, at first and at most.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MOST: Duration = Duration::from_secs(60);

/// When a target that could not be watched is tried again: each failure waits twice as long.
#[derive(Debug, Clone, Copy)]
struct Retry {
    at: Instant,
    delay: Duration,
}

impl Retry {
    fn new(now: Instant) -> Self {
        Self {
            at: now + RETRY_FIRST,
            delay: RETRY_FIRST,
        }
    }

    fn failed(&mut self, now: Instant) {
        self.delay = (self.delay * 2).min(RETRY_MOST);
        self.at = now + self.delay;
    }
}

/// The names in a buffer of `FILE_NOTIFY_INFORMATION` records; `None` when it does not hold
/// whole records.
fn parse_notifications(buffer: &[u8]) -> Files {
    const ACTION_MODIFIED: u32 = 3;
    let mut files = BTreeMap::new();
    let mut at = 0usize;
    loop {
        let word = |offset: usize| {
            let bytes = buffer.get(at.checked_add(offset)?..)?.get(..4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        let (next, action, length) = (word(0)?, word(4)?, word(8)? as usize);
        let name = buffer.get(at.checked_add(12)?..)?.get(..length)?;
        let units: Vec<u16> = name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .collect();
        *files.entry(String::from_utf16_lossy(&units)).or_default() |= action != ACTION_MODIFIED;
        if next == 0 {
            return Some(files);
        }
        at = at.checked_add(next as usize)?;
    }
}

#[cfg(windows)]
pub(crate) use live::{Root, Target, Watcher};

#[cfg(windows)]
mod live {
    use std::path::Path;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_KEY_DELETED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, ReadDirectoryChangesW,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, REG_NOTIFY_CHANGE_LAST_SET,
        REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC, RegNotifyChangeKeyValue,
    };
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};

    use super::{Files, Retry, parse_notifications};
    use crate::autostart::registry::{Key, wide};
    use crate::event_log::Signal;
    use crate::winpath::{is_local, patience};

    /// Targets one thread waits for, leaving room for the stop signal.
    const PER_THREAD: usize = 63;
    /// Attempts to watch something that keeps appearing and disappearing.
    const ATTEMPTS: usize = 8;
    /// Size of the buffer of a directory, in 32-bit words; more changes than fit are reported
    /// as unknown.
    const BUFFER_WORDS: usize = 16 * 1024;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Root {
        Machine,
        Users,
        #[cfg_attr(not(test), allow(dead_code))]
        CurrentUser,
    }

    impl Root {
        fn handle(self) -> HKEY {
            match self {
                Self::Machine => HKEY_LOCAL_MACHINE,
                Self::Users => HKEY_USERS,
                Self::CurrentUser => HKEY_CURRENT_USER,
            }
        }
    }

    /// Something to watch. While it does not exist, its nearest existing parent is watched.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Target {
        /// The values and the names of the subkeys of a key, or of everything below it.
        Key {
            root: Root,
            path: String,
            subtree: bool,
        },
        /// The files of a folder, or of everything below it.
        Folder { path: String, subtree: bool },
    }

    /// What Windows writes while a read is pending.
    struct Io {
        overlapped: OVERLAPPED,
        buffer: [u32; BUFFER_WORDS],
    }

    /// A pending `ReadDirectoryChangesW`.
    struct Directory {
        handle: HANDLE,
        /// Owned, and reached only through this pointer: no reference to it is made and it
        /// does not move while Windows may write to it. Freed in `drop`.
        io: *mut Io,
        pending: bool,
        subtree: bool,
        filter: u32,
    }

    impl Directory {
        fn open(path: &Path) -> Option<HANDLE> {
            let path = wide(path.to_str()?);
            // SAFETY: `path` is NUL-terminated; the folder is opened only to list its changes.
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            (handle != INVALID_HANDLE_VALUE).then_some(handle)
        }

        /// Takes ownership of `handle`; `event` is set when something changed.
        fn new(handle: HANDLE, event: &Signal, subtree: bool, filter: u32) -> Result<Self, u32> {
            // SAFETY: zeros are a valid `OVERLAPPED` and a valid buffer of numbers.
            let mut io = unsafe { Box::<Io>::new_zeroed().assume_init() };
            io.overlapped.hEvent = event.0;
            let mut directory = Self {
                handle,
                io: Box::into_raw(io),
                pending: false,
                subtree,
                filter,
            };
            directory.read()?;
            Ok(directory)
        }

        /// Asks for the next changes; only called when no read is pending.
        fn read(&mut self) -> Result<(), u32> {
            // SAFETY: `io` is valid until `drop`, which waits for the read to end before
            // freeing it. The pointers are made without references. The event is reset by
            // this call.
            let started = unsafe {
                ReadDirectoryChangesW(
                    self.handle,
                    (&raw mut (*self.io).buffer).cast(),
                    (BUFFER_WORDS * 4) as u32,
                    i32::from(self.subtree),
                    self.filter,
                    ptr::null_mut(),
                    &raw mut (*self.io).overlapped,
                    None,
                )
            };
            self.pending = started != 0;
            if self.pending {
                Ok(())
            } else {
                // SAFETY: reads the error of the call above.
                Err(unsafe { GetLastError() })
            }
        }

        /// The changes of the read that ended; `Err` when the folder cannot be read any more.
        fn completed(&mut self) -> Result<Files, ()> {
            let mut bytes = 0;
            // SAFETY: the read on this handle and structure has signalled its end.
            let done = unsafe {
                GetOverlappedResult(self.handle, &raw const (*self.io).overlapped, &mut bytes, 0)
            };
            if done == 0 {
                // Still pending, as far as `drop` is concerned.
                return Err(());
            }
            self.pending = false;
            // Nothing returned means that there were too many changes to list.
            if bytes == 0 {
                return Ok(None);
            }
            // SAFETY: the read has ended, so nothing writes to the buffer until the next one,
            // which is asked for after this reference is gone.
            let buffer = unsafe { &(*self.io).buffer };
            let data: Vec<u8> = buffer
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .take(bytes as usize)
                .collect();
            Ok(parse_notifications(&data))
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            // SAFETY: a pending read is cancelled and waited for before its memory is freed;
            // the pointer comes from `Box::into_raw`, and it and the handle are released only
            // here.
            unsafe {
                if self.pending {
                    CancelIoEx(self.handle, &raw const (*self.io).overlapped);
                    let mut bytes = 0;
                    GetOverlappedResult(
                        self.handle,
                        &raw const (*self.io).overlapped,
                        &mut bytes,
                        1,
                    );
                }
                CloseHandle(self.handle);
                drop(Box::from_raw(self.io));
            }
        }
    }

    enum Source {
        Key(#[allow(dead_code)] Key),
        Folder(Directory),
    }

    /// A notification that was asked for. `source` is dropped before the event it signals.
    struct Armed {
        source: Source,
        event: Signal,
        /// Levels between what is watched and the target; `0` watches the target itself.
        missing: usize,
    }

    fn register(key: &Key, subtree: bool, filter: u32, event: &Signal) -> u32 {
        // SAFETY: the key and the event are open; the request outlives this thread's calls and
        // ends when the key is closed.
        unsafe {
            RegNotifyChangeKeyValue(
                key.0,
                i32::from(subtree),
                filter | REG_NOTIFY_THREAD_AGNOSTIC,
                event.0,
                1,
            )
        }
    }

    /// Watches `target`, or its nearest existing parent.
    fn arm(target: &Target) -> Option<Armed> {
        match target {
            Target::Key {
                root,
                path,
                subtree,
            } => arm_key(root.handle(), path, *subtree),
            Target::Folder { path, subtree } => {
                // Its owner can hold the folder up, and whoever waits for the watch with it.
                patience::new_file();
                let armed = patience::bounded(|| Ok(arm_folder(Path::new(path), *subtree)));
                armed.ok().flatten()
            }
        }
    }

    fn arm_key(root: HKEY, path: &str, subtree: bool) -> Option<Armed> {
        let parts: Vec<&str> = path.split('\\').filter(|part| !part.is_empty()).collect();
        let prefix = |missing: usize| parts[..parts.len() - missing].join("\\");
        'attempt: for _ in 0..ATTEMPTS {
            for missing in 0..=parts.len() {
                let key = match Key::open(root, &prefix(missing)) {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(ERROR_KEY_DELETED) => continue 'attempt,
                    Err(_) => return None,
                };
                let event = Signal::new(false).ok()?;
                let status = if missing == 0 {
                    let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
                    register(&key, subtree, filter, &event)
                } else {
                    register(&key, false, REG_NOTIFY_CHANGE_NAME, &event)
                };
                match status {
                    0 => {}
                    ERROR_KEY_DELETED => continue 'attempt,
                    _ => return None,
                }
                // What appeared before the request was in place would not be told.
                if missing > 0 && matches!(Key::open(root, &prefix(missing - 1)), Ok(Some(_))) {
                    continue 'attempt;
                }
                return Some(Armed {
                    source: Source::Key(key),
                    event,
                    missing,
                });
            }
        }
        None
    }

    fn arm_folder(path: &Path, subtree: bool) -> Option<Armed> {
        // Opening a network folder would reach the network.
        if !is_local(&path.to_string_lossy()) {
            return None;
        }
        let parts: Vec<&Path> = path.ancestors().collect();
        'attempt: for _ in 0..ATTEMPTS {
            for (missing, folder) in parts.iter().enumerate() {
                if !folder.is_dir() {
                    continue;
                }
                let event = Signal::new(false).ok()?;
                let handle = Directory::open(folder)?;
                let directory = if missing == 0 {
                    let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                        | FILE_NOTIFY_CHANGE_DIR_NAME
                        | FILE_NOTIFY_CHANGE_LAST_WRITE
                        | FILE_NOTIFY_CHANGE_SIZE;
                    Directory::new(handle, &event, subtree, filter)
                } else {
                    Directory::new(handle, &event, false, FILE_NOTIFY_CHANGE_DIR_NAME)
                };
                let Ok(directory) = directory else {
                    continue 'attempt;
                };
                if missing > 0 && parts[missing - 1].is_dir() {
                    continue 'attempt;
                }
                return Some(Armed {
                    source: Source::Folder(directory),
                    event,
                    missing,
                });
            }
        }
        None
    }

    /// [`arm`], saying meanwhile that the thread may be held up.
    fn open(opening: &AtomicBool, target: &Target) -> Option<Armed> {
        opening.store(true, Ordering::Release);
        let armed = arm(target);
        opening.store(false, Ordering::Release);
        armed
    }

    struct Slot<T> {
        tag: T,
        target: Target,
        armed: Option<Armed>,
        /// Set while the target is not watched.
        retry: Option<Retry>,
    }

    impl<T: Copy> Slot<T> {
        /// Asks again for the next change, then reports the one that was signalled.
        fn fire(&mut self, opening: &AtomicBool, notify: &mut impl FnMut(T, Files)) {
            let Some(mut armed) = self.armed.take() else {
                return;
            };
            let before = armed.missing;
            // A watched folder keeps the changes made between two reads: its handle stays.
            if before == 0
                && let Source::Folder(directory) = &mut armed.source
                && let Ok(files) = directory.completed()
                && directory.read().is_ok()
            {
                self.armed = Some(armed);
                return notify(self.tag, files);
            }
            drop(armed);
            self.armed = open(opening, &self.target);
            let after = self.armed.as_ref().map(|armed| armed.missing);
            // A parent of a missing target changes for other reasons too.
            if before == 0 || after != Some(before) {
                notify(self.tag, None);
            }
        }
    }

    fn wait<T: Copy>(
        targets: Vec<(T, Target)>,
        stop: &Signal,
        unwatched: &AtomicUsize,
        opening: &AtomicBool,
        ready: mpsc::Sender<()>,
        mut notify: impl FnMut(T, Files),
    ) {
        let mut slots: Vec<Slot<T>> = targets
            .into_iter()
            .map(|(tag, target)| Slot {
                tag,
                target,
                armed: None,
                retry: None,
            })
            .collect();
        // Nobody holds up a key: they are watched before the start returns.
        for slot in &mut slots {
            if matches!(slot.target, Target::Key { .. }) {
                slot.armed = arm(&slot.target);
            }
        }
        let mut counted = 0;
        let mut count = |slots: &[Slot<T>]| {
            let now = slots.iter().filter(|slot| slot.armed.is_none()).count();
            unwatched.fetch_add(now, Ordering::AcqRel);
            unwatched.fetch_sub(counted, Ordering::AcqRel);
            counted = now;
        };
        count(&slots);
        let _ = ready.send(());
        // Folders that are held up must not add up: those left are tried later.
        let mut scan = patience::Scan::default();
        for at in 0..slots.len() {
            if stop.is_set() {
                return;
            }
            let slot = &mut slots[at];
            if matches!(slot.target, Target::Folder { .. }) && !scan.spent() {
                slot.armed = scan.file(|| open(opening, &slot.target));
                if slot.armed.is_some() {
                    let tag = slot.tag;
                    count(&slots);
                    // What changed before now is found by reading it again.
                    notify(tag, None);
                }
            }
        }
        for slot in &mut slots {
            slot.retry = slot.armed.is_none().then(|| Retry::new(Instant::now()));
        }
        loop {
            let handles: Vec<HANDLE> = std::iter::once(stop.0)
                .chain(
                    slots
                        .iter()
                        .filter_map(|s| s.armed.as_ref().map(|a| a.event.0)),
                )
                .collect();
            let now = Instant::now();
            let next = slots.iter().filter_map(|s| s.retry.map(|r| r.at)).min();
            let timeout = next.map_or(INFINITE, |at| {
                // Rounded up, so that the wait does not end just before it is due.
                at.saturating_duration_since(now).as_millis() as u32 + 1
            });
            // SAFETY: at most 64 handles, all open: the events live in `slots`, which does not
            // change during the wait.
            let woken = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout)
            };
            // A failed wait would spin: it ends the thread.
            if woken == WAIT_OBJECT_0 || woken == u32::MAX {
                break;
            }
            // One budget for all the folders tried again in this round: held ones must not
            // add up.
            let mut scan = patience::Scan::default();
            // Every signalled one, so that a busy target does not hide those after it.
            for slot in &mut slots {
                if stop.is_set() {
                    break;
                }
                match &slot.armed {
                    Some(armed) if armed.event.is_set() => slot.fire(opening, &mut notify),
                    Some(_) => {}
                    None if slot.retry.is_some_and(|r| r.at <= Instant::now()) => {
                        slot.armed = (!scan.spent())
                            .then(|| scan.file(|| open(opening, &slot.target)))
                            .flatten();
                        if slot.armed.is_some() {
                            notify(slot.tag, None);
                        } else if let Some(retry) = &mut slot.retry {
                            retry.failed(Instant::now());
                        }
                    }
                    None => {}
                }
                match (&slot.armed, slot.retry) {
                    (Some(_), _) => slot.retry = None,
                    (None, None) => slot.retry = Some(Retry::new(Instant::now())),
                    (None, Some(_)) => {}
                }
            }
            count(&slots);
        }
        if !stop.is_set() {
            slots.iter_mut().for_each(|slot| slot.armed = None);
            count(&slots);
        }
    }

    /// Threads that wait for changes until dropped.
    pub(crate) struct Watcher {
        stop: Arc<Signal>,
        /// Each with whether it is opening a target now.
        threads: Vec<(JoinHandle<()>, Arc<AtomicBool>)>,
        unwatched: Arc<AtomicUsize>,
    }

    impl Watcher {
        /// Returns once every key is watched. Folders, which their owner can hold up, are
        /// opened afterwards on the watching threads, and each is told as changed once it is
        /// watched. `notify` is told the tag of what changed, on a watching thread; the target
        /// is being watched again by then. It must not block for long: dropping the watcher
        /// waits for it. Each group has threads of its own, so that whoever holds up the
        /// targets of one does not hold up the others.
        pub(crate) fn start<T: Copy + Send + 'static>(
            groups: Vec<Vec<(T, Target)>>,
            notify: impl FnMut(T, Files) + Clone + Send + 'static,
        ) -> Result<Self, String> {
            let stop = Signal::new(false).map_err(|err| err.to_string())?;
            let mut watcher = Self {
                stop: Arc::new(stop),
                threads: Vec::new(),
                unwatched: Arc::new(AtomicUsize::new(0)),
            };
            let (ready, armed) = mpsc::channel();
            let mut shares = Vec::new();
            for group in groups {
                let mut targets = group.into_iter().peekable();
                while targets.peek().is_some() {
                    shares.push(targets.by_ref().take(PER_THREAD).collect::<Vec<_>>());
                }
            }
            for share in shares {
                let (stop, unwatched) = (Arc::clone(&watcher.stop), Arc::clone(&watcher.unwatched));
                let opening = Arc::new(AtomicBool::new(false));
                let theirs = Arc::clone(&opening);
                let (ready, notify) = (ready.clone(), notify.clone());
                let thread = thread::Builder::new()
                    .name("tripwarden-watch".to_owned())
                    .spawn(move || wait(share, &stop, &unwatched, &theirs, ready, notify))
                    .map_err(|err| format!("failed to spawn a watching thread: {err}"))?;
                watcher.threads.push((thread, opening));
            }
            drop(ready);
            for _ in &watcher.threads {
                armed
                    .recv()
                    .map_err(|_| "a watching thread stopped".to_owned())?;
            }
            Ok(watcher)
        }

        /// Targets that are not watched right now.
        pub(crate) fn unwatched(&self) -> usize {
            self.unwatched.load(Ordering::Acquire)
        }
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            self.stop.set();
            for (thread, opening) in self.threads.drain(..) {
                // One held up in an open is left behind: it ends once that does.
                if !opening.load(Ordering::Acquire) {
                    let _ = thread.join();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(names: &[(&str, bool)]) -> Files {
        Some(names.iter().map(|&(n, s)| (n.to_owned(), s)).collect())
    }

    #[test]
    fn a_burst_is_read_once_after_it_ends() {
        let start = Instant::now();
        let ms = |n| start + Duration::from_millis(n);
        let mut debounce = Debounce::default();
        assert_eq!(debounce.next_due(), None);
        debounce.push(1, files(&[("a", false)]), Some(Timestamp(10)), ms(0));
        debounce.push(
            1,
            files(&[("b", true), ("a", true)]),
            Some(Timestamp(20)),
            ms(300),
        );
        assert!(debounce.due(ms(799)).is_empty());
        assert_eq!(debounce.next_due(), Some(ms(800)));
        // The time is that of the latest change.
        assert_eq!(
            debounce.due(ms(800)),
            [(1, files(&[("a", true), ("b", true)]), Some(Timestamp(20)))]
        );
        assert!(debounce.due(ms(10_000)).is_empty());
    }

    #[test]
    fn a_constant_stream_is_still_read_within_5_seconds() {
        let start = Instant::now();
        let mut debounce = Debounce::default();
        let mut read_at = Vec::new();
        for step in 0..200u64 {
            let now = start + Duration::from_millis(step * 100);
            if !debounce.due(now).is_empty() {
                read_at.push(step * 100);
            }
            debounce.push(1, None, None, now);
        }
        assert_eq!(read_at, [5000, 10_000, 15_000]);
    }

    #[test]
    fn a_source_read_seldom_waits_5_seconds() {
        let start = Instant::now();
        let mut debounce = Debounce::default();
        debounce.seldom(1);
        debounce.push(1, None, None, start);
        debounce.push(2, None, None, start);
        assert_eq!(debounce.due(start + QUIET).len(), 1);
        assert!(debounce.due(start + AT_LEAST - QUIET).is_empty());
        assert_eq!(debounce.due(start + AT_LEAST).len(), 1);
    }

    #[test]
    fn unknown_or_too_many_files_mean_everything() {
        let start = Instant::now();
        let later = start + AT_LEAST;
        let mut debounce = Debounce::default();
        debounce.push(1, files(&[("a", false)]), None, start);
        debounce.push(1, None, Some(Timestamp(5)), start);
        debounce.push(1, files(&[("b", false)]), None, start);
        for n in 0..=MAX_FILES {
            debounce.push(2, files(&[(&n.to_string(), false)]), None, start);
        }
        assert_eq!(
            debounce.due(later),
            [(1, None, Some(Timestamp(5))), (2, None, None)]
        );
    }

    #[test]
    fn a_target_that_cannot_be_watched_is_tried_less_and_less_often() {
        let start = Instant::now();
        let mut retry = Retry::new(start);
        assert_eq!(retry.at, start + RETRY_FIRST);
        let mut waits = Vec::new();
        let mut now = retry.at;
        for _ in 0..6 {
            retry.failed(now);
            waits.push((retry.at - now).as_secs());
            now = retry.at;
        }
        assert_eq!(waits, [10, 20, 40, 60, 60, 60]);
    }

    #[test]
    fn notification_records_are_read_within_their_buffer() {
        let record = |next: u32, action: u32, name: &str| {
            let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let mut bytes = Vec::new();
            for word in [next, action, units.len() as u32] {
                bytes.extend(word.to_le_bytes());
            }
            bytes.extend(units);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes
        };
        let first = record(0, 1, r"a\b");
        let mut two = record(first.len() as u32, 1, r"a\b");
        two.extend(record(0, 3, "c"));
        assert_eq!(
            parse_notifications(&two),
            files(&[(r"a\b", true), ("c", false)])
        );
        // Anything inconsistent means that everything has to be read.
        for bad in [&two[..two.len() - 8], &first[..8], &[][..]] {
            assert_eq!(parse_notifications(bad), None, "{}", bad.len());
        }
        let mut lying = first.clone();
        lying[8] = 200;
        assert_eq!(parse_notifications(&lying), None);
    }
}

#[cfg(all(test, windows))]
pub(crate) mod system_tests {
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::mpsc::{self, Receiver};
    use std::time::{SystemTime, UNIX_EPOCH};

    use tripwarden_core::{AutostartEntry, Change};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteKeyW, RegDeleteTreeW,
        RegSetKeyValueW,
    };

    use super::*;
    use crate::autostart::registry::{run_key, wide};
    use crate::autostart::{Inventory, diff, variables};
    use crate::winpath::oplock::{Oplock, held};
    use crate::winpath::patience;

    const PARENT: &str = r"Software\TripwardenTest";

    #[test]
    fn a_held_folder_does_not_hold_up_the_start_of_a_watch() {
        let folder = std::env::temp_dir().join(format!("tripwarden-watch-held-{}", unique()));
        std::fs::create_dir(&folder).expect("create folder");
        let target = Target::Folder {
            path: folder.to_string_lossy().into_owned(),
            subtree: false,
        };
        let lock = Oplock::closed_folder(&folder);
        let unwatched = held(lock, Duration::from_secs(60), || {
            let watcher = Watcher::start(vec![vec![((), target)]], |(), _| {}).expect("start");
            watcher.unwatched()
        });
        // Left to be tried again.
        assert_eq!(unwatched, 1);
        std::fs::remove_dir(&folder).expect("remove folder");
    }

    #[test]
    fn a_held_folder_delays_neither_the_start_nor_the_other_groups() {
        let [first, second] = [TempDir::new(), TempDir::new()];
        let lock = Oplock::closed_folder(&first.0);
        let groups = vec![vec![(1, first.target(""))], vec![(2, second.target(""))]];
        let (tx, rx) = mpsc::channel();
        // Less than the time a held folder is waited for: what comes within it did not wait.
        let soon = patience::PATIENCE;
        held(lock, Duration::from_secs(60), move || {
            let began = Instant::now();
            let watcher = Watcher::start(groups, move |tag, files| {
                let _ = tx.send((tag, files));
            })
            .expect("start");
            // Told once it is watched: what changed before is to be read then.
            assert_eq!(rx.recv_timeout(Duration::from_secs(30)), Ok((2, None)));
            assert!(began.elapsed() < soon);
            assert_eq!(watcher.unwatched(), 1);
            let began = Instant::now();
            drop(watcher);
            assert!(began.elapsed() < soon);
        });
    }

    fn unique() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        format!("{}-{nanos:x}", std::process::id())
    }

    /// A key of this test, removed with everything in it even when the test fails.
    pub(crate) struct TestKey(pub(crate) String);

    impl TestKey {
        pub(crate) fn new() -> Self {
            Self(format!(r"{PARENT}\{}", unique()))
        }

        pub(crate) fn create(&self, below: &str) {
            let path = wide(&format!("{}{below}", self.0));
            let mut key: HKEY = ptr::null_mut();
            // SAFETY: creates a key of this test under `HKCU`; the handle is closed at once.
            unsafe {
                let mut create = || {
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        path.as_ptr(),
                        0,
                        ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_WRITE,
                        ptr::null(),
                        &mut key,
                        ptr::null_mut(),
                    )
                };
                // Another test may be removing the shared parent.
                let mut status = create();
                for _ in 0..100 {
                    if status != windows_sys::Win32::Foundation::ERROR_KEY_DELETED {
                        break;
                    }
                    status = create();
                }
                assert_eq!(status, 0);
                RegCloseKey(key);
            }
        }

        pub(crate) fn set(&self, name: &str, data: &str) {
            let (path, name, data) = (wide(&self.0), wide(name), wide(data));
            // SAFETY: NUL-terminated strings and the size of `data` in bytes.
            let status = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            };
            assert_eq!(status, 0);
        }

        /// A key below this one, set by the `_and_keep` methods: only `self` removes it.
        pub(crate) fn below(&self, below: &str) -> Self {
            Self(format!("{}{below}", self.0))
        }

        pub(crate) fn set_number_and_keep(self, name: &str, number: u32) {
            let (path, name) = (wide(&self.0), wide(name));
            // SAFETY: NUL-terminated strings and a 32-bit value.
            let status = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    name.as_ptr(),
                    REG_DWORD,
                    (&raw const number).cast(),
                    4,
                )
            };
            std::mem::forget(self);
            assert_eq!(status, 0);
        }

        fn remove_value(&self, name: &str) {
            let (path, name) = (wide(&self.0), wide(name));
            // SAFETY: NUL-terminated strings.
            let status =
                unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, path.as_ptr(), name.as_ptr()) };
            assert_eq!(status, 0);
        }

        fn delete(&self) {
            let path = wide(&self.0);
            // SAFETY: deletes the key of this test and what is below it.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr()) };
            // SAFETY: as above; the key itself, when the tree call left it.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) };
        }

        fn read(&self) -> Vec<AutostartEntry> {
            let mut found = Inventory::default();
            run_key(HKEY_CURRENT_USER, &self.0, "test", &variables(), &mut found);
            assert!(found.failed.is_empty());
            found.entries
        }

        fn target(&self, below: &str, subtree: bool) -> Target {
            Target::Key {
                root: Root::CurrentUser,
                path: format!("{}{below}", self.0),
                subtree,
            }
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            self.delete();
            let parent = wide(PARENT);
            // SAFETY: removes the shared parent only when no other test left a key in it.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, parent.as_ptr()) };
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("tripwarden-watch-{}", unique()));
            std::fs::create_dir_all(&path).expect("create folder");
            Self(path)
        }

        fn target(&self, below: &str) -> Target {
            Target::Folder {
                path: self.0.join(below).to_string_lossy().into_owned(),
                subtree: true,
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn watch(target: Target) -> (Watcher, Receiver<Files>) {
        let folder = matches!(target, Target::Folder { .. });
        let (tx, rx) = mpsc::channel();
        let watcher = Watcher::start(vec![vec![((), target)]], move |(), files| {
            let _ = tx.send(files);
        })
        .expect("start watching");
        if folder {
            // Told once it is watched.
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(None));
        }
        assert_eq!(watcher.unwatched(), 0);
        (watcher, rx)
    }

    /// Waits for a notification and lets the ones that follow it arrive.
    fn notified(rx: &Receiver<Files>) -> Vec<Files> {
        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a notification");
        let mut all = vec![first];
        while let Ok(more) = rx.recv_timeout(Duration::from_millis(200)) {
            all.push(more);
        }
        all
    }

    fn changes(before: &[AutostartEntry], after: &[AutostartEntry]) -> Vec<(Change, String)> {
        diff(before, after)
            .into_iter()
            .map(|(change, entry)| (change, entry.command))
            .collect()
    }

    #[test]
    fn values_added_modified_and_removed_are_noticed() {
        let key = TestKey::new();
        key.create("");
        let (_watcher, rx) = watch(key.target("", false));

        key.set("v", "one.exe");
        notified(&rx);
        let one = key.read();
        assert_eq!(changes(&[], &one), [(Change::Added, "one.exe".to_owned())]);

        key.set("v", "two.exe");
        notified(&rx);
        let two = key.read();
        assert_eq!(
            changes(&one, &two),
            [
                (Change::Removed, "one.exe".to_owned()),
                (Change::Added, "two.exe".to_owned())
            ]
        );

        key.remove_value("v");
        notified(&rx);
        assert_eq!(
            changes(&two, &key.read()),
            [(Change::Removed, "two.exe".to_owned())]
        );
    }

    #[test]
    fn no_change_of_200_in_a_row_is_missed() {
        let key = TestKey::new();
        key.create("");
        let (_watcher, rx) = watch(key.target("", false));
        for n in 0..200 {
            key.set(&format!("v{n}"), "a.exe");
        }
        // What is read after the last notification has them all.
        let mut debounce = Debounce::default();
        let mut read = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline && read.len() < 200 {
            if let Ok(files) = rx.recv_timeout(Duration::from_millis(50)) {
                debounce.push((), files, None, Instant::now());
            }
            if !debounce.due(Instant::now()).is_empty() {
                read = key.read();
            }
        }
        assert_eq!(read.len(), 200);
    }

    #[test]
    fn a_key_created_later_or_recreated_is_watched() {
        let key = TestKey::new();
        // Neither the key nor its parent exists yet.
        let (_watcher, rx) = watch(key.target(r"\Below\Run", false));
        for _ in 0..2 {
            key.create(r"\Below\Run");
            notified(&rx);
            let below = TestKey(format!(r"{}\Below\Run", key.0));
            below.set("v", "a.exe");
            notified(&rx);
            std::mem::forget(below);
            key.delete();
            notified(&rx);
        }
    }

    #[test]
    fn a_subtree_is_watched_when_asked() {
        let key = TestKey::new();
        key.create(r"\a\b");
        let (_watcher, rx) = watch(key.target("", true));
        TestKey(format!(r"{}\a\b", key.0)).set_and_keep("v", "x");
        notified(&rx);
    }

    impl TestKey {
        /// Sets a value in a key owned by another guard.
        pub(crate) fn set_and_keep(self, name: &str, data: &str) {
            self.set(name, data);
            std::mem::forget(self);
        }
    }

    #[test]
    fn files_added_changed_and_removed_are_named() {
        let dir = TempDir::new();
        std::fs::create_dir(dir.0.join("sub")).expect("create folder");
        let (_watcher, rx) = watch(dir.target(""));
        let file = dir.0.join("sub").join("a.txt");
        let names = |rx: &Receiver<Files>| -> BTreeMap<String, bool> {
            notified(rx)
                .into_iter()
                .flat_map(|files| files.expect("named files"))
                .collect()
        };

        std::fs::write(&file, b"one").expect("write");
        assert!(names(&rx).contains_key(r"sub\a.txt"));
        std::fs::write(&file, b"three").expect("write");
        assert!(names(&rx).contains_key(r"sub\a.txt"));
        std::fs::remove_file(&file).expect("remove");
        assert_eq!(names(&rx).get(r"sub\a.txt"), Some(&true));
    }

    #[test]
    fn a_folder_created_later_or_recreated_is_watched() {
        let dir = TempDir::new();
        let (_watcher, rx) = watch(dir.target(r"later\Startup"));
        let folder = dir.0.join("later").join("Startup");
        for _ in 0..2 {
            std::fs::create_dir_all(&folder).expect("create folder");
            notified(&rx);
            std::fs::write(folder.join("a.txt"), b"x").expect("write");
            notified(&rx);
            std::fs::remove_dir_all(dir.0.join("later")).expect("remove folder");
            notified(&rx);
        }
    }
}
