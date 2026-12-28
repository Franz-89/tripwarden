//! The service: the collector, the core, the analysis, the actions and the pipe joined.
//!
//! Threads: the core thread owns [`tripwarden_service::Core`] and takes everything from one
//! bounded queue; one thread follows the collector; one analyzes files; one keeps the rules
//! current; one runs actions, which the core thread does not wait for; the pipe has its own,
//! and is not needed for the others to work.
//! Nothing here is about a console.

mod actions;
mod analysis;
mod engine;
mod folder;
mod log;
mod owner;
mod paths;
mod pipe;
mod queue;
mod requests;
mod source;
mod updates;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Arc;

use tripwarden_intel::Compile;
use tripwarden_service::CoreConfig;
use tripwarden_win::actions::{Places, WindowsSystem, windows_folder};
use tripwarden_win::download::RulesDownload;
use tripwarden_win::rules_compiler::RulesCompiler;

pub(crate) use log::one_line;
pub(crate) use requests::longest_answer;
pub(crate) use source::{INSTALLED_SESSION, run_session};

use self::analysis::WindowsTools;
use self::engine::{Limits, Parts};
use self::log::Log;
use self::queue::Queue;
use self::updates::{Sources, Timing};

/// Where the service works and answers.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    /// The full path of the data folder.
    pub data: PathBuf,
    /// The name of the pipe.
    pub pipe: String,
    /// The name of the trace session.
    pub session: String,
    /// Accept a data folder below folders that others may replace, as a user's own. Unsafe:
    /// only for a run while developing.
    pub unsafe_data_folder: bool,
    /// Download the published rules while the settings want them.
    pub update_rules: bool,
}

/// Stops a service that is running, or is about to, and says how far it is.
#[derive(Clone, Default)]
pub(crate) struct Stopper(Arc<Queue>);

impl Stopper {
    pub fn stop(&self) {
        self.0.ask_stop();
    }

    /// Whether the core is running.
    pub fn ready(&self) -> bool {
        self.0.is_ready()
    }

    /// Whether a user has asked it to stop.
    pub fn asked(&self) -> bool {
        self.0.stop_asked()
    }

    /// Whether it has been asked to stop, or has failed.
    pub fn stopping(&self) -> bool {
        self.0.stopping_since().is_some()
    }
}

/// Adds a line to the log of a service whose data folder is `data`.
pub(crate) fn note(data: &std::path::Path, line: &str) {
    if let Ok(log) = Log::open(data) {
        log.line(line);
    }
}

/// Runs the service until `stopper` or a request stops it. Installs nothing.
pub(crate) fn run(options: &Options, stopper: &Stopper) -> Result<(), String> {
    let queue = Arc::clone(&stopper.0);
    // So that `status` and `findings` can tell that the pipe is the service's.
    let owned = owner::administrators();
    // The folder, then the log in it: all that fails from here on is told there.
    let folder = folder::hold(&options.data, options.unsafe_data_folder)?;
    let data = folder.path().to_owned();
    let log =
        Arc::new(Log::open(&data).map_err(|error| format!("the log cannot be opened: {error}"))?);
    if let Err(error) = owned {
        log.line(&format!("the pipe is not owned by administrators: {error}"));
    }
    if options.unsafe_data_folder {
        log.line("unsafe: others may replace the folders above the data folder");
    }
    let result = protect(data, options, queue, Arc::clone(&log));
    if let Err(error) = &result {
        log.line(error);
    }
    result
}

fn protect(
    data: PathBuf,
    options: &Options,
    queue: Arc<Queue>,
    log: Arc<Log>,
) -> Result<(), String> {
    let (pipe, session) = (&options.pipe, options.session.clone());
    let windows = windows_folder().map_err(|error| format!("no Windows folder: {error}"))?;
    let places = Places::of_this_pc(data.join("quarantine"))
        .map_err(|error| format!("the places of this PC cannot be read: {error}"))?;
    let program = std::env::current_exe()
        .map_err(|error| format!("this program cannot be found: {error}"))?
        .with_file_name("tripwarden-scan.exe");
    let mut folders = crate::evaluate::folders(|name| std::env::var(name).ok());
    folders.windows = windows.to_string_lossy().into_owned();

    let config = CoreConfig {
        dir: data.clone(),
        folders,
        separators: Vec::new(),
    };
    let (tools_data, tools_log) = (data.clone(), Arc::clone(&log));
    let compiled_by = program.clone();
    let updates = options.update_rules.then(|| Sources {
        fetch: Box::new(RulesDownload),
        compiler: Box::new(move || {
            let compiler = RulesCompiler::new(&compiled_by)?;
            Ok(Box::new(compiler) as Box<dyn Compile>)
        }),
        timing: Timing::default(),
    });
    let parts = Parts {
        source: move |previous, events| source::collect(data, session, previous, events),
        tools: move || WindowsTools::new(program.clone(), &tools_data, Arc::clone(&tools_log)),
        actor: WindowsSystem::new(places),
        updates,
    };
    // Requests wait in the queue until the core takes them.
    let (name, pipe_log) = (pipe.to_owned(), Arc::clone(&log));
    let pipe = pipe::keep_open(name, Arc::clone(&queue), pipe_log, pipe::warn_in_windows)
        .map_err(|error| format!("the pipe thread cannot start: {error}"))?;
    let result = engine::serve(config, parts, Arc::clone(&queue), log, Limits::default());
    // Also after a failure: whoever still waits for an answer is told that there is none.
    queue.stop();
    pipe.close();
    result
}
