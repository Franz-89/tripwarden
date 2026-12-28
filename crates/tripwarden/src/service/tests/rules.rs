//! The rules: the thread that updates them, with a download and a compiler that are not those of
//! this PC, and what the analysis makes of what is in the data folder.

use std::fs;
use std::io::{self, Cursor, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::Sha256;
use tripwarden_intel::{Compile, CompileError, Compiled, DownloadError, Fetch, current_rules};
use tripwarden_protocol::{Part, Settings};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::super::analysis::{Tools, WindowsTools};
use super::super::log::Log;
use super::super::queue::{Message, Queue};
use super::super::updates::{Sources, Timing, Updates};
use super::{FakeSystem, SOON, log_of, start_after, wait_for};

/// Long enough to see that nothing happens.
const QUIET: Duration = Duration::from_millis(400);
const NOW: Timing = Timing {
    first: Duration::ZERO,
    wake: Duration::from_millis(30),
};

#[derive(Default)]
struct Calls {
    fetched: AtomicUsize,
    /// What the download waits for, when it is to hang.
    hold: Mutex<Option<Receiver<()>>>,
    failing: AtomicBool,
}

struct FakeFetch(Arc<Calls>);

impl Fetch for FakeFetch {
    fn fetch(&mut self, _: &str, out: &mut dyn Write) -> Result<(), DownloadError> {
        self.0.fetched.fetch_add(1, Ordering::SeqCst);
        if let Some(release) = self.0.hold.lock().unwrap().take() {
            let _ = release.recv();
        }
        if self.0.failing.load(Ordering::SeqCst) {
            return Err(DownloadError::Status(503));
        }
        out.write_all(&package()).map_err(DownloadError::Write)
    }
}

/// A zip as the published one, with invented text.
fn package() -> Vec<u8> {
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("packages/core/yara-rules-core.yar", stored)
        .unwrap();
    zip.write_all(b"rule invented { condition: false }")
        .unwrap();
    zip.finish().unwrap().into_inner()
}

struct FakeCompiler;

impl Compile for FakeCompiler {
    fn version(&self) -> String {
        "test".into()
    }

    fn compile(&mut self, _: &str, target: &Path) -> Result<Compiled, CompileError> {
        fs::write(target, "compiled").map_err(|_| CompileError::Failed)?;
        Ok(Compiled { rules: 2000 })
    }
}

fn sources(calls: &Arc<Calls>, timing: Timing) -> Sources {
    Sources {
        fetch: Box::new(FakeFetch(Arc::clone(calls))),
        compiler: Box::new(|| Ok(Box::new(FakeCompiler))),
        timing,
    }
}

struct Thread {
    dir: tempfile::TempDir,
    queue: Arc<Queue>,
    calls: Arc<Calls>,
}

impl Thread {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            queue: Arc::default(),
            calls: Arc::default(),
        }
    }

    fn start(&self, sources: Sources) -> Updates {
        let log = Arc::new(Log::open(self.dir.path()).unwrap());
        let folder = self.dir.path().join("rules");
        Updates::start(folder, sources, Arc::clone(&self.queue), log).unwrap()
    }

    fn told(&self, limit: Duration) -> bool {
        match self.queue.pop(Instant::now() + limit) {
            Some(Message::RulesChanged) => true,
            None => false,
            Some(_) => panic!("another message"),
        }
    }

    fn fetched(&self) -> usize {
        self.calls.fetched.load(Ordering::SeqCst)
    }

    fn logged(&self, text: &str) -> usize {
        log_of(self.dir.path()).matches(text).count()
    }
}

#[test]
fn due_rules_are_installed_and_told_once() {
    let thread = Thread::new();
    let updates = thread.start(sources(&thread.calls, NOW));
    updates.want(true);
    assert!(thread.told(SOON));
    let current = current_rules(&thread.dir.path().join("rules")).unwrap();
    assert_eq!(current.unwrap().rules, 2000);
    // The next looks find that it is not time.
    assert!(!thread.told(QUIET));
    assert_eq!(thread.fetched(), 1);
    assert_eq!(thread.logged("YARA rules: installed, 2000 rules"), 1);
    assert_eq!(thread.logged("YARA rules:"), 1);
}

#[test]
fn a_failed_first_attempt_is_told_and_logged() {
    let thread = Thread::new();
    thread.calls.failing.store(true, Ordering::SeqCst);
    let updates = thread.start(sources(&thread.calls, NOW));
    updates.want(true);
    assert!(thread.told(SOON));
    assert!(!thread.told(QUIET));
    assert_eq!(thread.logged("YARA rules: not updated"), 1);
}

#[test]
fn nothing_is_downloaded_without_a_compiler() {
    let thread = Thread::new();
    let mut sources = sources(&thread.calls, NOW);
    sources.compiler = Box::new(|| Err(io::ErrorKind::NotFound.into()));
    let updates = thread.start(sources);
    updates.want(true);
    assert!(thread.told(SOON));
    assert!(!thread.told(QUIET));
    assert_eq!(thread.fetched(), 0);
}

#[test]
fn nothing_is_downloaded_while_the_rules_are_off_and_turning_them_on_wakes() {
    let thread = Thread::new();
    let timing = Timing {
        wake: Duration::from_secs(600),
        ..NOW
    };
    let updates = thread.start(sources(&thread.calls, timing));
    updates.want(false);
    assert!(!thread.told(QUIET));
    assert_eq!(thread.fetched(), 0);
    updates.want(true);
    assert!(thread.told(SOON));
    assert_eq!(thread.fetched(), 1);
}

#[test]
fn the_first_look_waits_also_when_the_settings_change() {
    let thread = Thread::new();
    let timing = Timing {
        first: Duration::from_secs(600),
        ..NOW
    };
    let updates = thread.start(sources(&thread.calls, timing));
    updates.want(true);
    updates.want(true);
    assert!(!thread.told(QUIET));
    assert_eq!(thread.fetched(), 0);
}

#[test]
fn missing_rules_are_a_failure_only_once_an_attempt_has_failed() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(Calls::default());
    calls.failing.store(true, Ordering::SeqCst);
    let (release, hold) = mpsc::channel();
    *calls.hold.lock().unwrap() = Some(hold);
    let updating = sources(&calls, NOW);
    let mut service = start_after(dir.path(), FakeSystem::default(), None, Some(updating));
    wait_for("the download", || calls.fetched.load(Ordering::SeqCst) == 1);
    thread::sleep(QUIET);
    assert!(service.status().failed_parts.is_empty());
    release.send(()).unwrap();
    wait_for("the failed part", || {
        service.status().failed_parts == [Part::YaraRules]
    });
    service.stop();
}

#[test]
fn new_rules_are_taken_up_by_the_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(Calls::default());
    let (release, hold) = mpsc::channel();
    *calls.hold.lock().unwrap() = Some(hold);
    let updating = sources(&calls, NOW);
    let mut service = start_after(dir.path(), FakeSystem::default(), None, Some(updating));
    wait_for("the settings", || {
        service.analysis.applied.load(Ordering::SeqCst) == 1
    });
    release.send(()).unwrap();
    wait_for("the new rules", || {
        service.analysis.applied.load(Ordering::SeqCst) == 2
    });
    service.stop();
}

#[test]
fn a_download_under_way_does_not_hold_up_the_stop() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(Calls::default());
    let (release, hold) = mpsc::channel();
    *calls.hold.lock().unwrap() = Some(hold);
    let updating = sources(&calls, NOW);
    let mut service = start_after(dir.path(), FakeSystem::default(), None, Some(updating));
    wait_for("the download", || calls.fetched.load(Ordering::SeqCst) == 1);
    let begun = Instant::now();
    service.stop();
    assert!(begun.elapsed() < Duration::from_secs(3));
    drop(release);
}

/// A manifest and its file, as an update leaves them.
fn install(data: &Path, content: &[u8]) -> std::path::PathBuf {
    let folder = data.join("rules");
    fs::create_dir_all(&folder).unwrap();
    let name = "yara-rules-20260101-000000000.compiled";
    let digest = Sha256(Hasher::digest(b"compiled").into());
    let manifest = format!(
        "tripwarden-rules 1\ncreated 1\nrules 2000\npackage {digest}\nfile {name}\n\
         length 8\nsha256 {digest}\ncompiler {digest}\n"
    );
    fs::write(folder.join("yara-rules.manifest"), manifest).unwrap();
    fs::write(folder.join(name), content).unwrap();
    folder.join(name)
}

#[test]
fn the_analysis_takes_the_current_rules_or_those_written_by_hand() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let program = data.join("program");
    fs::write(&program, "program").unwrap();
    let log = Arc::new(Log::open(data).unwrap());
    let mut tools = WindowsTools::new(program, data, log);
    let settings = Settings {
        observe_only: true,
        hash_lists: false,
        yara_rules: true,
        full_script_logging: false,
    };
    let mut applied = |expected| {
        let parts = tools.apply(settings, expected);
        let failed = parts.contains(&(Part::YaraRules, true));
        (failed, tools.rules().map(Path::to_owned))
    };

    assert_eq!(applied(true), (false, None));
    assert_eq!(applied(false), (true, None));
    let by_hand = data.join("rules.bin");
    fs::write(&by_hand, "by hand").unwrap();
    assert_eq!(applied(false), (false, Some(by_hand.clone())));
    let current = install(data, b"compiled");
    assert_eq!(applied(false), (false, Some(current)));
    // Damaged rules are a failure until rebuilt; what was written by hand still protects.
    install(data, b"damaged!");
    assert_eq!(applied(true), (true, Some(by_hand.clone())));
    fs::remove_file(by_hand).unwrap();
    assert_eq!(applied(true), (true, None));
}

/// Said of every folder read whole for the first time in a run, told before or not.
#[test]
fn a_folder_never_told_that_is_read_whole_is_no_news() {
    use tripwarden_core::Engine as _;
    let mut engine = tripwarden_rules::RulesEngine::new(Default::default());
    let kind = tripwarden_core::EventKind::FolderUnread {
        change: tripwarden_core::Change::Removed,
        location: tripwarden_core::WinPath::new(r"C:\Users\user\Desktop"),
        reason: tripwarden_core::Unexamined::Unreadable,
        suspects: Vec::new(),
    };
    let at = tripwarden_core::Timestamp(1_000);
    assert!(
        engine
            .observe(&tripwarden_core::Event { at, kind })
            .is_empty()
    );
}
