//! `tripwarden service`: the service as the service control manager runs it.

use tripwarden_win::install::{self, Hosted};
use tripwarden_win::pipe::PIPE_NAME;

use crate::service::{self, INSTALLED_SESSION, Options, Stopper};

#[derive(Clone)]
struct Installed {
    options: Options,
    stopper: Stopper,
}

impl Hosted for Installed {
    fn run(&self) -> Result<(), String> {
        service::run(&self.options, &self.stopper)
    }

    fn ready(&self) -> bool {
        self.stopper.ready()
    }

    fn stop(&self) {
        self.stopper.stop();
    }

    fn stopping(&self) -> bool {
        self.stopper.stopping()
    }

    fn stop_asked(&self) -> bool {
        self.stopper.asked()
    }

    fn note(&self, problem: &str) {
        service::note(&self.options.data, problem);
    }
}

/// Runs as the installed service until it is stopped.
pub(crate) fn run() -> Result<(), String> {
    let data = install::data_folder().map_err(|error| format!("no data folder: {error}"))?;
    let installed = Installed {
        options: Options {
            data,
            pipe: PIPE_NAME.to_owned(),
            session: INSTALLED_SESSION.to_owned(),
            unsafe_data_folder: false,
            update_rules: true,
        },
        stopper: Stopper::default(),
    };
    install::host(installed).map_err(|error| {
        format!("this command is for the service control manager; use `start`: {error}")
    })
}
