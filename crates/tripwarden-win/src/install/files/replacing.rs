//! The installed programs give their places to others, and what an interrupted run left is
//! repaired.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use super::{BACK, CHANGES, Files, Found, OLD, inspect};
use crate::install::flow::{PROGRAMS, Program, Step};
use crate::install::requests::{add_name, hold_open_to_us, move_new, patient, remove_if_there};

/// What is done to the place of one program.
struct Change {
    program: Program,
    /// The file that gets the name of the program; without it the name is left free.
    from: Option<PathBuf>,
    /// Where the program that is there goes.
    aside: PathBuf,
}

impl Files {
    /// A name of this run only: what an earlier one left may still be held.
    pub(super) fn beside(&self, program: Program, mark: &str) -> PathBuf {
        let name = program.file_name();
        self.program.join(format!("{name}{mark}-{}", self.run))
    }

    /// Puts the copies in the place of the installed programs.
    pub(super) fn put_in(&mut self) -> Step {
        let changes = PROGRAMS.map(|program| Change {
            program,
            from: Some(self.staged(program)),
            aside: self.beside(program, OLD),
        });
        self.exchange(&changes)?;
        self.switched = changes
            .into_iter()
            .map(|change| {
                (
                    change.program,
                    change.aside.exists().then_some(change.aside),
                )
            })
            .collect();
        // Before the service starts, so that its program has no other name. One that cannot go
        // now is left for the end: the service is not to wait for whoever holds it.
        let _ = PROGRAMS
            .iter()
            .try_for_each(|&program| remove_if_there(&self.staged(program)));
        Ok(())
    }

    /// Puts the programs from before [`Files::put_in`] back in their place.
    pub(super) fn put_back(&mut self) -> Step {
        let changes: Vec<_> = std::mem::take(&mut self.switched)
            .into_iter()
            .map(|(program, from)| Change {
                program,
                from,
                aside: self.beside(program, BACK),
            })
            .collect();
        // Never takes a program away without having the other to put in its place.
        for from in changes.iter().filter_map(|change| change.from.as_ref()) {
            if !from.try_exists().map_err(|error| error.to_string())? {
                return Err(format!("{} is gone", from.display()));
            }
        }
        self.exchange(&changes)
    }

    /// Makes all the changes or none, so that the programs are of one version. Others can only
    /// refuse the renames, which come first: the names given after them, and those that undo
    /// them, cannot be refused. In between the programs are missing. A rename that replaces has
    /// no such moment, but any user could keep it waiting for ever.
    fn exchange(&self, changes: &[Change]) -> Step {
        let said = |change: &Change, error: io::Error| {
            format!("{} cannot be replaced: {error}", change.program.file_name())
        };
        let mut away = Vec::new();
        for change in changes {
            let installed = self.installed(change.program);
            if !installed
                .try_exists()
                .map_err(|error| self.undo(&away, &[], said(change, error)))?
            {
                continue;
            }
            let moved = move_new(&installed, &change.aside);
            // A failure may be reported for a rename that was made.
            if moved.is_ok() || !installed.exists() {
                away.push(change);
            }
            moved.map_err(|error| self.undo(&away, &[], said(change, error)))?;
        }
        for (done, change) in changes.iter().enumerate() {
            let Some(from) = &change.from else { continue };
            add_name(from, &self.installed(change.program))
                .map_err(|error| self.undo(&away, &changes[..done], said(change, error)))?;
        }
        // The renames are on the disk when they return, the new names only after this.
        if let Some(names) = &self.names {
            let _ = names.sync_all();
        }
        Ok(())
    }

    /// Takes away the programs `placed` and gives those that are `away` their names again.
    /// Returns the error with what could not be done.
    fn undo(&self, away: &[&Change], placed: &[Change], mut error: String) -> String {
        for change in placed.iter().filter(|change| change.from.is_some()) {
            // It keeps the name that it came from.
            let _ = remove_if_there(&self.installed(change.program));
        }
        for change in away {
            let installed = self.installed(change.program);
            if add_name(&change.aside, &installed).is_err() && !installed.exists() {
                error += &format!(". {}", missing(change.program, &change.aside));
            }
        }
        error
    }

    /// Holds the folder of the programs, and repairs what is in it.
    pub(super) fn hold_names(&self) -> Step<File> {
        match hold_open_to_us(&self.program) {
            Ok(names) => self.repair().map(|()| names),
            Err(error) => {
                let error = format!("{} cannot be used: {error}", self.program.display());
                Err(match self.repair() {
                    Ok(()) => error,
                    Err(more) => format!("{error}. {more}"),
                })
            }
        }
    }

    /// Puts back a program that an interrupted run left only under its other name, so that
    /// whatever fails from here on it is there.
    pub(super) fn repair(&self) -> Step {
        let failed =
            |error: io::Error| format!("{} cannot be used: {error}", self.program.display());
        let Found::Ours(_held) = inspect(&self.program, CHANGES).map_err(failed)? else {
            return Ok(());
        };
        let entries = patient(|| fs::read_dir(&self.program)).map_err(failed)?;
        let names: Vec<_> = entries
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        for program in PROGRAMS {
            let installed = self.installed(program);
            let start = format!("{}{OLD}", program.file_name());
            // They end with the time: the last is the newest.
            let old = names.iter().filter(|name| name.starts_with(&start)).max();
            let Some(old) = old.filter(|_| !installed.exists()) else {
                continue;
            };
            let old = self.program.join(old);
            add_name(&old, &installed)
                .map_err(|error| format!("{error}. {}", missing(program, &old)))?;
        }
        Ok(())
    }
}

/// What to say when a program is left without its name.
pub(super) fn missing(program: Program, aside: &Path) -> String {
    let name = program.file_name();
    let who = match program {
        Program::Service => "The service",
        Program::Analyzer => "The analyzer",
        Program::Window => "The window",
    };
    format!(
        "{who} has no program now: {name} is missing. The one that was there is {}: run \
         `install --start` again, or rename it to {name}",
        aside.display()
    )
}
