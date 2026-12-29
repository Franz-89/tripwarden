//! One canonical form for the paths found on this PC, and whether looking at one would touch
//! the network.

#[cfg(windows)]
use tripwarden_core::WinPath;

/// Most links followed before a path is given up.
#[cfg(any(windows, test))]
const MAX_LINKS: usize = 32;

/// The form of an absolute path that Windows would open for `path`: backslashes, no `.`, `..`,
/// doubled separators, trailing dots or spaces, and no `\\?\` or `\??\` prefix where it says
/// nothing. Only text is looked at. Anything else is returned with backslashes only.
pub(crate) fn canonical(path: &str) -> String {
    let path = path.replace('/', r"\");
    let verbatim = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"));
    let Some(rest) = verbatim else {
        return tidy(&path);
    };
    if let Some(share) = rest.get(..4).filter(|h| h.eq_ignore_ascii_case(r"UNC\")) {
        return tidy(&format!(r"\\{}", &rest[share.len()..]));
    }
    // A verbatim path is taken letter by letter: it loses its prefix only when that changes
    // nothing.
    if tidy(rest) == rest && is_drive(rest) {
        rest.to_owned()
    } else {
        format!(r"\\?\{rest}")
    }
}

/// `path` as Windows opens it letter by letter: otherwise `a.exe.` would open `a.exe`.
#[cfg(windows)]
pub(crate) fn literal(path: &str) -> std::path::PathBuf {
    if is_drive(path) {
        format!(r"\\?\{path}").into()
    } else {
        path.into()
    }
}

/// `X:\` at the start.
fn is_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
}

/// Normalises the separators and segments of a drive or network path, as Win32 does.
fn tidy(path: &str) -> String {
    // What the path starts with and how many segments `..` cannot remove.
    let (head, rest, fixed) = if is_drive(path) {
        (&path[..3], &path[3..], 0)
    } else if let Some(rest) = path
        .strip_prefix(r"\\")
        .filter(|rest| !rest.starts_with(['?', '.']))
    {
        (r"\\", rest, 2)
    } else {
        return path.to_owned();
    };
    let ends_open = !rest.ends_with('\\');
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = rest.split('\\').filter(|s| !s.is_empty()).peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." => {}
            ".." => {
                if kept.len() > fixed {
                    kept.pop();
                }
            }
            _ => {
                let segment = if segments.peek().is_none() && ends_open {
                    segment.trim_end_matches(['.', ' '])
                } else if segment.ends_with('.') && !segment.ends_with("..") {
                    &segment[..segment.len() - 1]
                } else {
                    segment
                };
                if !segment.is_empty() {
                    kept.push(segment);
                }
            }
        }
    }
    format!("{head}{}", kept.join(r"\"))
}

/// Where the volume of a path on a disk ends: after `X:\` or `\\?\Volume{..}\`.
#[cfg(any(windows, test))]
pub(crate) fn root_length(path: &str) -> Option<usize> {
    let drive = path.strip_prefix(r"\\?\").unwrap_or(path);
    if is_drive(drive) {
        return Some(path.len() - drive.len() + 3);
    }
    let volume = r"\\?\Volume{";
    let head = path.get(..volume.len())?;
    head.eq_ignore_ascii_case(volume)
        .then(|| path[volume.len()..].find('\\'))
        .flatten()
        .map(|end| volume.len() + end + 1)
}

/// Whether `path` can be looked at without reaching the network. `remote` tells whether a
/// volume root is not a local disk, and `link` gives where a symbolic link or junction leads.
#[cfg(any(windows, test))]
pub(crate) fn stays_local(
    path: &str,
    remote: &dyn Fn(&str) -> bool,
    link: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let mut path = canonical(path);
    'follow: for _ in 0..MAX_LINKS {
        let Some(root) = root_length(&path) else {
            return false;
        };
        if remote(&path[..root]) {
            return false;
        }
        let ends = path[root..]
            .match_indices('\\')
            .map(|(at, _)| root + at)
            .chain((path.len() > root).then_some(path.len()));
        for end in ends {
            let Some(target) = link(&path[..end]) else {
                continue;
            };
            let target = target.replace('/', r"\");
            let parent = &path[..path[..end].rfind('\\').unwrap_or(0).max(root - 1)];
            let whole = target.starts_with(r"\\") || target.starts_with(r"\??\");
            let absolute = if whole || is_drive(&target) {
                target
            } else if let Some(rooted) = target.strip_prefix('\\') {
                format!("{}{rooted}", &path[..root])
            } else {
                format!(r"{parent}\{target}")
            };
            path = canonical(&format!("{absolute}{}", &path[end..]));
            continue 'follow;
        }
        return true;
    }
    false
}

/// Whether there is no disk at all at `root`: a stick taken out, or a letter of another user.
#[cfg(windows)]
pub(crate) fn is_no_root(root: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    // `DRIVE_NO_ROOT_DIR`.
    let root: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `root` is NUL-terminated.
    unsafe { GetDriveTypeW(root.as_ptr()) == 1 }
}

/// [`stays_local`] on this PC. Links are read without being followed.
#[cfg(windows)]
pub fn is_local(path: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    // `DRIVE_UNKNOWN`, `DRIVE_NO_ROOT_DIR` and `DRIVE_REMOTE`.
    const NOT_LOCAL: [u32; 3] = [0, 1, 4];
    let remote = |root: &str| {
        let root: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `root` is NUL-terminated.
        NOT_LOCAL.contains(&unsafe { GetDriveTypeW(root.as_ptr()) })
    };
    let link = |prefix: &str| {
        let meta = std::fs::symlink_metadata(prefix).ok()?;
        if !meta.file_type().is_symlink() {
            return None;
        }
        // A link that cannot be read could lead anywhere.
        Some(std::fs::read_link(prefix).map_or_else(
            |_| r"\\unreadable\link".to_owned(),
            |target| target.to_string_lossy().into_owned(),
        ))
    };
    stays_local(path, &remote, &link)
}

/// Whether a file with these attributes keeps its content elsewhere, as OneDrive does: reading it
/// would download it.
#[cfg(windows)]
pub(crate) fn is_online_only(attributes: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };
    let elsewhere = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    attributes & elsewhere != 0
}

/// Time limits for requests on files that others can hold up. An opportunistic lock that is
/// never answered keeps an open, a rename or a deletion waiting for ever, and any user can take
/// one on a file or folder of theirs. The waiting request can be cancelled from another thread
/// (`CancelSynchronousIo`): it then fails with `ERROR_OPERATION_ABORTED`.
#[cfg(windows)]
pub(crate) mod patience {
    use std::cell::Cell;
    use std::io;
    use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_TERMINATE};

    /// How long, in all, the opens and changes of one file may take; a holder that answers its
    /// lock, as an indexer or a sync program does, needs far less.
    pub(crate) const PATIENCE: Duration = Duration::from_secs(5);
    /// Given to a request when nothing is left, enough for one that nobody holds up.
    const LEAST: Duration = Duration::from_millis(100);
    /// A request that begins after the limit is cancelled this often.
    const AGAIN: Duration = Duration::from_millis(20);

    thread_local! {
        /// What is left for the file this thread works on.
        static LEFT: Cell<Duration> = const { Cell::new(PATIENCE) };
    }

    /// Begins the work on another file.
    pub(crate) fn new_file() {
        LEFT.set(PATIENCE);
    }

    /// Whether others have held up the file for all the time there was.
    pub(crate) fn exhausted() -> bool {
        LEFT.get().is_zero()
    }

    /// Runs `call`, which opens or changes the file, within what is left for it.
    pub(crate) fn bounded<T>(call: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let begun = Instant::now();
        let done = within(LEFT.get().max(LEAST), call);
        LEFT.set(LEFT.get().saturating_sub(begun.elapsed()));
        done
    }

    /// Runs `call`; once `limit` has passed, every synchronous request of this thread that is
    /// still waiting is cancelled, until `call` returns. For a single read it is used directly,
    /// so that the time to read a large file does not count.
    pub(crate) fn within<T>(
        limit: Duration,
        call: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let _armed = Armed::new(Instant::now() + limit)?;
        call()
    }

    /// A call shorter than this is nobody holding anything up, and costs a scan nothing.
    const QUICK: Duration = Duration::from_millis(50);

    /// The time others may hold up one scan of many files, all told: each file has its own
    /// limit besides, and once this is spent the rest are not to be opened at all.
    pub(crate) struct Scan(Duration);

    impl Default for Scan {
        fn default() -> Self {
            Self(PATIENCE)
        }
    }

    impl Scan {
        pub(crate) fn spent(&self) -> bool {
            self.0.is_zero()
        }

        /// Does the work on one file of the scan.
        pub(crate) fn file<T>(&mut self, work: impl FnOnce() -> T) -> T {
            new_file();
            let begun = Instant::now();
            let done = work();
            let took = begun.elapsed();
            if took >= QUICK {
                self.0 = self.0.saturating_sub(took);
            }
            done
        }
    }

    struct Waiting {
        ticket: u64,
        thread: u32,
        deadline: Instant,
    }

    static WAITING: Mutex<(u64, Vec<Waiting>)> = Mutex::new((0, Vec::new()));
    static CHANGED: Condvar = Condvar::new();

    fn waiting() -> MutexGuard<'static, (u64, Vec<Waiting>)> {
        // Nothing is left half done under this lock.
        WAITING.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A limit on the requests of this thread, until dropped.
    struct Armed(u64);

    impl Armed {
        fn new(deadline: Instant) -> io::Result<Self> {
            static WATCHER: OnceLock<bool> = OnceLock::new();
            let watching = *WATCHER.get_or_init(|| {
                let watcher = thread::Builder::new().name("tripwarden-patience".into());
                watcher.spawn(watch).is_ok()
            });
            if !watching {
                return Err(io::Error::other("requests cannot be given a time limit"));
            }
            let mut waiting = waiting();
            waiting.0 += 1;
            let ticket = waiting.0;
            if waiting.1.iter().all(|other| deadline < other.deadline) {
                CHANGED.notify_one();
            }
            waiting.1.push(Waiting {
                ticket,
                // SAFETY: no arguments.
                thread: unsafe { GetCurrentThreadId() },
                deadline,
            });
            Ok(Self(ticket))
        }
    }

    impl Drop for Armed {
        /// Under the lock that the watcher cancels under: nothing is cancelled after this.
        fn drop(&mut self) {
            waiting().1.retain(|other| other.ticket != self.0);
        }
    }

    fn watch() {
        let mut waiting = waiting();
        loop {
            let now = Instant::now();
            for late in waiting.1.iter_mut().filter(|late| late.deadline <= now) {
                cancel(late.thread);
                late.deadline = now + AGAIN;
            }
            waiting = match waiting.1.iter().map(|other| other.deadline).min() {
                None => CHANGED
                    .wait(waiting)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(next) => {
                    let left = next.saturating_duration_since(Instant::now());
                    let woken = CHANGED.wait_timeout(waiting, left);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
    }

    fn cancel(thread: u32) {
        // SAFETY: the thread is alive, as it is inside `within`, which it cannot leave while
        // the lock is held. The handle is closed once. With nothing to cancel, nothing happens.
        unsafe {
            let handle = OpenThread(THREAD_TERMINATE, 0, thread);
            if !handle.is_null() {
                CancelSynchronousIo(handle);
                CloseHandle(handle);
            }
        }
    }
}

/// Opens the file at `path` to read its content, for the service: only a file on a disk of this
/// PC, letter by letter, not through a symbolic link or other reparse point at its end, and
/// shared so that no other program is disturbed.
#[cfg(windows)]
pub(crate) fn open_local_file(path: &WinPath) -> Result<std::fs::File, OpenError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    if path.lossy || path.text.contains(['\0', '/']) {
        return Err(OpenError::NotAccepted("The path cannot be used as it is."));
    }
    let literal = literal(&path.text);
    if !literal.to_str().is_some_and(is_local) {
        return Err(OpenError::NotAccepted(
            "The file is not on a disk of this PC.",
        ));
    }
    patience::new_file();
    let file = patience::bounded(|| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(literal)
    })
    .map_err(|error| match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_OPERATION_ABORTED) => {
            OpenError::NotAccepted("Another program is holding the file.")
        }
        _ => OpenError::System(error),
    })?;
    let attributes = file
        .metadata()
        .map_err(OpenError::System)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(OpenError::NotAccepted(
            "It is a folder or a link, not a file.",
        ));
    }
    if is_online_only(attributes) {
        return Err(OpenError::NotAccepted(
            "The content of the file is not on this PC.",
        ));
    }
    Ok(file)
}

/// Why [`open_local_file`] gave no file.
#[cfg(windows)]
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The service does not open such a path; the reason is a sentence.
    NotAccepted(&'static str),
    System(std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_path_becomes_one() {
        for (path, expected) in [
            (r"C:\a\x.exe", r"C:\a\x.exe"),
            (r"C:\Windows\..\Users\a\x.exe", r"C:\Users\a\x.exe"),
            (r"C:\\Program Files\\V\\\a.exe", r"C:\Program Files\V\a.exe"),
            ("C:/Program Files//V/a.exe", r"C:\Program Files\V\a.exe"),
            (r"\\?\C:\a\x.exe", r"C:\a\x.exe"),
            (r"\??\C:\a\x.exe", r"C:\a\x.exe"),
            (r"C:\a\.\b\..\x.exe", r"C:\a\x.exe"),
            (r"C:\..\..\x.exe", r"C:\x.exe"),
            (r"C:\dir.\x.exe. . ", r"C:\dir\x.exe"),
            (r"C:\dir \x.exe", r"C:\dir \x.exe"),
            (r"C:\a\...\x", r"C:\a\...\x"),
            (r"C:\a\", r"C:\a"),
            (r"C:\", r"C:\"),
            (r"C:\a\..", r"C:\"),
            ("//server/share/x", r"\\server\share\x"),
            (r"\\server\share\..\..\x", r"\\server\share\x"),
            (r"\\?\UNC\server\share\x", r"\\server\share\x"),
            (r"\??\unc\server\share\x", r"\\server\share\x"),
            // Names that only a verbatim path can say.
            (r"\\?\C:\dir.\x.exe", r"\\?\C:\dir.\x.exe"),
            (r"\\?\C:\a\..\x.exe", r"\\?\C:\a\..\x.exe"),
            (r"\\.\pipe\x", r"\\.\pipe\x"),
            (r"dir/a.exe", r"dir\a.exe"),
            ("", ""),
        ] {
            assert_eq!(canonical(path), expected, "{path}");
            assert_eq!(canonical(expected), expected, "{path} again");
        }
    }

    #[test]
    fn network_forms_mapped_drives_and_links_out_are_not_local() {
        let remote = |root: &str| root.eq_ignore_ascii_case(r"Z:\");
        let link = |prefix: &str| {
            let target = match prefix {
                r"C:\out" => r"\\?\UNC\server\share",
                r"C:\mapped" => r"Z:\x",
                r"C:\in" => r"D:\data",
                r"C:\d\rel" => r"..\out",
                r"C:\loop" => r"C:\loop",
                r"C:\mount" => r"\\?\Volume{1234}\",
                _ => return None,
            };
            Some(target.to_owned())
        };
        for path in [
            r"C:\a.exe",
            r"c:\in\a.exe",
            r"\\?\C:\dir.\a.exe",
            r"C:\mount\a.exe",
            r"C:\",
        ] {
            assert!(stays_local(path, &remote, &link), "{path}");
        }
        for path in [
            "//server/x",
            r"\\server\x",
            r"\\?\UNC\server\x",
            r"\??\UNC\server\x",
            r"Z:\a.exe",
            r"C:\out\a.exe",
            r"C:\out",
            r"C:\mapped\a.exe",
            r"C:\d\rel\a.exe",
            r"C:\loop\a.exe",
            r"a.exe",
        ] {
            assert!(!stays_local(path, &remote, &link), "{path}");
        }
    }
}

/// Opportunistic locks that are not answered, as any user can take on a file or folder of theirs.
#[cfg(all(test, windows))]
pub(crate) mod oplock {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, GENERIC_READ, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
    const CACHE_READ: u32 = 1;
    const CACHE_HANDLE: u32 = 2;
    const CACHE_WRITE: u32 = 4;

    #[repr(C)]
    struct Input {
        version: u16,
        length: u16,
        level: u32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Output {
        version: u16,
        length: u16,
        original: u32,
        new: u32,
        flags: u32,
        access_mode: u32,
        share_mode: u16,
    }

    /// A lock that is never acknowledged; released when dropped.
    pub(crate) struct Oplock {
        file: File,
        event: OwnedHandle,
        // Written by Windows while the request is pending.
        overlapped: Box<OVERLAPPED>,
        output: Box<Output>,
    }

    // SAFETY: the pointer in `OVERLAPPED` is the event handle; a request can be waited for and
    // cancelled from any thread.
    unsafe impl Send for Oplock {}

    impl Oplock {
        /// Read, write and handle caching: whoever opens the file to read it waits.
        pub(crate) fn file(path: &Path) -> Self {
            Self::take(path, GENERIC_READ, CACHE_READ | CACHE_WRITE | CACHE_HANDLE)
        }

        /// Read and handle caching, which leaves others reading: they wait to rename or delete.
        pub(crate) fn shared_file(path: &Path) -> Self {
            Self::take(path, GENERIC_READ, CACHE_READ | CACHE_HANDLE)
        }

        /// As [`Oplock::shared_file`] on a handle that only looks at attributes, which no share
        /// mode keeps out.
        pub(crate) fn attributes_only(path: &Path) -> Self {
            Self::take(path, FILE_READ_ATTRIBUTES, CACHE_READ | CACHE_HANDLE)
        }

        /// On a folder, held with the right to delete it: whoever does not share that waits.
        pub(crate) fn folder(path: &Path) -> Self {
            Self::take(path, DELETE, CACHE_READ | CACHE_HANDLE)
        }

        /// On a folder shared with nobody, as its owner can hold it: whoever opens it to list
        /// it, or anything in it, waits.
        pub(crate) fn closed_folder(path: &Path) -> Self {
            Self::sharing(path, GENERIC_READ, 0, CACHE_READ | CACHE_HANDLE)
        }

        fn take(path: &Path, access: u32, level: u32) -> Self {
            let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            Self::sharing(path, access, all, level)
        }

        fn sharing(path: &Path, access: u32, share: u32, level: u32) -> Self {
            let file = OpenOptions::new()
                .access_mode(access)
                .share_mode(share)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
                .open(path)
                .expect("open to lock");
            // SAFETY: an unnamed event, not set, reset by hand.
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            assert!(!event.is_null());
            // SAFETY: the handle is new and owned here.
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            let mut lock = Self {
                file,
                overlapped: Box::new(OVERLAPPED {
                    hEvent: event.as_raw_handle(),
                    ..OVERLAPPED::default()
                }),
                event,
                output: Box::default(),
            };
            let input = Input {
                version: 1,
                length: size_of::<Input>() as u16,
                level,
                // A request, not an acknowledgment.
                flags: 1,
            };
            // SAFETY: the buffers have the sizes passed; the output and the structure live on
            // the heap until `drop` has seen the request end.
            let done = unsafe {
                DeviceIoControl(
                    lock.file.as_raw_handle(),
                    FSCTL_REQUEST_OPLOCK,
                    (&raw const input).cast(),
                    size_of::<Input>() as u32,
                    (&raw mut *lock.output).cast(),
                    size_of::<Output>() as u32,
                    ptr::null_mut(),
                    &mut *lock.overlapped,
                )
            };
            let error = io::Error::last_os_error();
            assert!(
                done == 0 && error.raw_os_error() == Some(ERROR_IO_PENDING as i32),
                "no lock on {path:?}: {error}"
            );
            lock
        }

        /// Whether another asked for what breaks the lock, within `limit`.
        pub(crate) fn broken(&self, limit: Duration) -> bool {
            // SAFETY: the event is open.
            let waited = unsafe {
                WaitForSingleObject(self.event.as_raw_handle(), limit.as_millis() as u32)
            };
            waited == WAIT_OBJECT_0
        }
    }

    impl Drop for Oplock {
        fn drop(&mut self) {
            let mut moved = 0;
            // SAFETY: the request was started on this handle with this structure.
            unsafe {
                CancelIoEx(self.file.as_raw_handle(), &*self.overlapped);
                GetOverlappedResult(self.file.as_raw_handle(), &*self.overlapped, &mut moved, 1);
            }
        }
    }

    /// Answers like a well-behaved holder: lets go a moment after it is asked to.
    pub(crate) fn polite(path: &Path) -> thread::JoinHandle<bool> {
        let path: PathBuf = path.into();
        let (ready, is_ready) = mpsc::channel();
        let holder = thread::spawn(move || {
            let lock = Oplock::file(&path);
            ready.send(()).expect("the test waits");
            let asked = lock.broken(Duration::from_secs(20));
            thread::sleep(Duration::from_millis(300));
            asked
        });
        is_ready.recv().expect("lock taken");
        holder
    }

    /// What `call` gives while `lock` is held and never answered. It fails the test when that
    /// takes longer than `limit`: the lock is then released, so that the call ends.
    pub(crate) fn held<T: Send>(
        lock: Oplock,
        limit: Duration,
        call: impl FnOnce() -> T + Send,
    ) -> T {
        thread::scope(|scope| {
            let (sender, answer) = mpsc::channel();
            let begun = Instant::now();
            scope.spawn(move || sender.send(call()));
            let answer = answer.recv_timeout(limit);
            drop(lock);
            answer.unwrap_or_else(|_| panic!("still waiting after {:?}", begun.elapsed()))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::winpath::{OpenError, open_local_file};
        use std::io::Read;
        use tripwarden_core::WinPath;

        struct Folder(PathBuf);

        impl Folder {
            fn new(name: &str) -> Self {
                let name = format!("tripwarden-oplock-{}-{name}", std::process::id());
                let temp = std::env::temp_dir().to_string_lossy().into_owned();
                let folder = PathBuf::from(crate::file_facts::long_path(temp)).join(name);
                std::fs::create_dir_all(&folder).expect("folder");
                Self(folder)
            }

            fn file(&self) -> (PathBuf, WinPath) {
                let path = self.0.join("held.bin");
                std::fs::write(&path, b"a harmless file of a test").expect("write");
                let text = WinPath::new(crate::winpath::canonical(&path.to_string_lossy()));
                (path, text)
            }
        }

        impl Drop for Folder {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn a_lock_that_is_not_answered_does_not_hold_up_an_open() {
            let folder = Folder::new("open");
            let (path, text) = folder.file();
            let begun = Instant::now();
            let opened = held(Oplock::file(&path), Duration::from_secs(9), || {
                open_local_file(&text).map(drop)
            });
            assert!(
                matches!(opened, Err(OpenError::NotAccepted(_))),
                "{opened:?}"
            );
            // It did wait for an answer.
            assert!(begun.elapsed() >= Duration::from_secs(4));
            open_local_file(&text).expect("free again");
            // Looking at the attributes alone never waits.
            held(Oplock::file(&path), Duration::from_secs(1), || {
                std::fs::symlink_metadata(&path).expect("attributes");
                std::fs::metadata(&path).expect("attributes");
            });
        }

        #[test]
        fn a_holder_that_answers_in_a_moment_is_waited_for() {
            let folder = Folder::new("polite");
            let (path, text) = folder.file();
            let holder = polite(&path);
            open_local_file(&text).expect("opened");
            assert!(
                holder.join().expect("holder"),
                "the lock was not in the way"
            );
        }

        #[test]
        fn a_locked_range_fails_a_read_at_once() {
            let folder = Folder::new("range");
            let (path, text) = folder.file();
            let holder = OpenOptions::new().read(true).write(true).open(&path);
            let holder = holder.expect("open");
            holder.lock().expect("lock");
            let begun = Instant::now();
            let mut file = open_local_file(&text).expect("a locked range can be opened");
            let error = file.read(&mut [0; 8]).expect_err("locked");
            // `ERROR_LOCK_VIOLATION`.
            assert_eq!(error.raw_os_error(), Some(33));
            assert!(begun.elapsed() < Duration::from_secs(1));
        }
    }
}
