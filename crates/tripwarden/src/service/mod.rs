//! The service: the collector, the core, the analysis, the actions and the pipe joined.
//!
//! Threads: the core thread owns [`tripwarden_service::Core`] and takes everything from one
//! bounded queue; one thread follows the collector; one analyzes files and is the only one that
//! starts programs; one runs actions; the pipe has its own. Nothing here is about a console.

mod actions;
mod analysis;
mod engine;
mod folder;
mod log;
mod owner;
mod queue;
mod requests;
mod source;

#[cfg(test)]
mod tests;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use tripwarden_service::CoreConfig;
use tripwarden_win::actions::{Places, WindowsSystem, windows_folder};
use tripwarden_win::pipe::{Limits as PipeLimits, Server};

pub(crate) use log::{date, one_line};

use self::analysis::WindowsTools;
use self::engine::{Limits, Parts};
use self::log::Log;
use self::queue::Queue;
use self::requests::{ANSWER, Requests};

/// Where the service works and answers.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    /// The full path of the data folder.
    pub data: PathBuf,
    /// The name of the pipe.
    pub pipe: String,
}

/// Stops a service that is running, or is about to.
#[derive(Clone, Default)]
pub(crate) struct Stopper(Arc<Queue>);

impl Stopper {
    pub fn stop(&self) {
        self.0.stop();
    }
}

/// Runs the service until `stopper` or a request stops it. Installs nothing.
pub(crate) fn run(options: &Options, stopper: &Stopper) -> Result<(), String> {
    let queue = Arc::clone(&stopper.0);
    // Before the pipe, so that `status` and `findings` can tell that it is the service's.
    let owned = owner::administrators();
    // First of all: when another program has the name, nothing else is made or touched.
    // Requests wait in the queue until the core takes them.
    let requests = Requests {
        queue: Arc::clone(&queue),
        wait: ANSWER,
    };
    let mut server =
        Server::start(&options.pipe, requests, PipeLimits::default()).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                format!("another program already has the pipe name {}", options.pipe)
            } else {
                format!("the pipe cannot be opened: {error}")
            }
        })?;

    let _folder = folder::hold(&options.data)?;
    let log = Arc::new(
        Log::open(&options.data).map_err(|error| format!("the log cannot be opened: {error}"))?,
    );
    if let Err(error) = owned {
        log.line(&format!("the pipe is not owned by administrators: {error}"));
    }

    let windows = windows_folder().map_err(|error| format!("no Windows folder: {error}"))?;
    let places = Places::of_this_pc(options.data.join("quarantine"))
        .map_err(|error| format!("the places of this PC cannot be read: {error}"))?;
    let program = std::env::current_exe()
        .map_err(|error| format!("this program cannot be found: {error}"))?
        .with_file_name("tripwarden-scan.exe");
    let mut folders = crate::evaluate::folders(|name| std::env::var(name).ok());
    folders.windows = windows.to_string_lossy().into_owned();

    let config = CoreConfig {
        dir: options.data.clone(),
        folders,
        separators: Vec::new(),
    };
    let (data, tools_log) = (options.data.clone(), Arc::clone(&log));
    let remembered = options.data.clone();
    let parts = Parts {
        source: move |previous, events| source::collect(remembered, previous, events),
        tools: move || WindowsTools::new(program.clone(), &data, Arc::clone(&tools_log)),
        actor: WindowsSystem::new(places),
    };
    let result = engine::serve(config, parts, queue, Arc::clone(&log), Limits::default());
    server.stop();
    if let Err(error) = &result {
        log.line(error);
    }
    result
}
