//! Keeps the published rules current, on a thread of its own: it downloads them when it is time
//! to, and has them compiled. The analysis thread is told through the core to take them up.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_intel::{Compile, Fetch, RulesUpdate, RulesUpdater};

use super::log::{Log, now};
use super::queue::{Message, Queue};

/// The waits of the thread; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    /// From the start of the service to the first look, so as not to add to the work of a start.
    pub first: Duration,
    /// Between two looks. Most find that it is not time yet.
    pub wake: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(2 * 60),
            wake: Duration::from_secs(60 * 60),
        }
    }
}

/// Makes the compiler; asked again while it cannot.
pub(crate) type MakeCompiler = Box<dyn FnMut() -> io::Result<Box<dyn Compile>> + Send>;

/// What the thread uses: the real parts, or those of a test.
pub(crate) struct Sources {
    pub fetch: Box<dyn Fetch + Send>,
    pub compiler: MakeCompiler,
    pub timing: Timing,
}

/// The way to the thread, which ends once this is dropped and it is done.
pub(crate) struct Updates {
    wanted: Sender<bool>,
}

impl Updates {
    /// Updates the rules in `folder`, while [`Updates::want`] says so. After new rules, and after
    /// the first attempt whatever came of it, [`Message::RulesChanged`] is put in the queue.
    pub fn start(
        folder: PathBuf,
        sources: Sources,
        queue: Arc<Queue>,
        log: Arc<Log>,
    ) -> io::Result<Self> {
        let (wanted, incoming) = mpsc::channel();
        // Never joined: a download or a compilation under way must not hold up the stop.
        thread::Builder::new()
            .name("tripwarden-updates".into())
            .spawn(move || work(folder, sources, &incoming, &queue, &log))?;
        Ok(Self { wanted })
    }

    /// Follows the settings.
    pub fn want(&self, on: bool) {
        // The thread ends only when this is dropped.
        let _ = self.wanted.send(on);
    }
}

fn work(folder: PathBuf, mut sources: Sources, wanted: &Receiver<bool>, queue: &Queue, log: &Log) {
    let mut updater = RulesUpdater::new(folder);
    let mut compiler = None;
    let mut on = false;
    let mut attempted = false;
    let start = Instant::now() + sources.timing.first;
    loop {
        let left = start.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match wanted.recv_timeout(left) {
            Ok(new) => on = new,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
    loop {
        // What was said meanwhile: only the latest counts.
        on = wanted.try_iter().last().unwrap_or(on);
        if on && queue.stopping_since().is_none() {
            let done = catch_unwind(AssertUnwindSafe(|| {
                attempt(&mut updater, &mut sources, &mut compiler, log)
            }));
            let installed = done.unwrap_or_else(|_| {
                log.line("the update of the rules failed unexpectedly");
                compiler = None;
                false
            });
            if installed || !attempted {
                attempted = true;
                queue.push_result(Message::RulesChanged);
            }
        }
        match wanted.recv_timeout(sources.timing.wake) {
            Ok(new) => on = new,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Looks whether new rules are due, and says in the log what came of an attempt. Returns whether
/// new ones are in place.
fn attempt(
    updater: &mut RulesUpdater,
    sources: &mut Sources,
    compiler: &mut Option<Box<dyn Compile>>,
    log: &Log,
) -> bool {
    if compiler.is_none() {
        match (sources.compiler)() {
            Ok(made) => *compiler = Some(made),
            Err(error) => {
                log.line(&format!(
                    "YARA rules: not updated: the analyzer program cannot be read: {error}"
                ));
                return false;
            }
        }
    }
    let Some(compiler) = compiler else {
        return false;
    };
    match updater.update(now(), &mut *sources.fetch, &mut **compiler) {
        Ok(RulesUpdate::NotDue { .. }) => false,
        Ok(RulesUpdate::Unchanged { rules }) => {
            log.line(&format!("YARA rules: unchanged, {rules} rules"));
            false
        }
        Ok(RulesUpdate::Installed(current)) => {
            log.line(&format!("YARA rules: installed, {} rules", current.rules));
            true
        }
        Err(error) => {
            log.line(&format!("YARA rules: not updated: {error}"));
            false
        }
    }
}
