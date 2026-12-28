//! What installing, uninstalling, starting and stopping do, in which order, and how they go
//! back when a step fails. Nothing here touches the PC: that is for [`Disk`] and [`Services`].

/// The two programs that are installed, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    Service,
    Analyzer,
}

pub(crate) const PROGRAMS: [Program; 2] = [Program::Service, Program::Analyzer];

impl Program {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Service => "tripwarden.exe",
            Self::Analyzer => "tripwarden-scan.exe",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Folder {
    Program,
    Data,
}

/// Whether the service is there, and doing something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Absent,
    Stopped,
    /// Running, starting or stopping.
    Active,
}

/// The data folder as an uninstall finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Data {
    Missing,
    /// Made by another: not to be read or deleted.
    Foreign,
    Ours {
        quarantined: u64,
    },
}

pub(crate) type Step<T = ()> = Result<T, String>;

/// The files and folders of an installation. A step that returns lines has something to tell
/// the user.
pub(crate) trait Disk {
    /// Keeps every other installation and removal out until this one is over.
    fn lock(&mut self) -> Step;
    /// Opens the programs to be copied, and keeps them open. Changes nothing.
    fn open_sources(&mut self) -> Step;
    /// Makes the folder, or checks the one there is; one made by another is set aside.
    fn prepare(&mut self, folder: Folder) -> Step<Vec<String>>;
    /// Copies the program beside the installed one, which stays as it is.
    fn stage(&mut self, program: Program) -> Step<Vec<String>>;
    /// Puts the copy in the place of the installed program, keeping that one.
    fn switch_in(&mut self, program: Program) -> Step;
    /// Undoes [`Disk::switch_in`].
    fn switch_back(&mut self, program: Program) -> Step;
    /// Removes the copies and the programs that were replaced.
    fn finish(&mut self) -> Vec<String>;
    /// Lets the analyzer read the rules, when there are some.
    fn grant_rules(&mut self) -> Step;
    fn data(&mut self) -> Step<Data>;
    fn remove_programs(&mut self) -> Step<Vec<String>>;
    fn remove_data(&mut self) -> Step;
}

/// The service control manager, for the service of Tripwarden.
pub(crate) trait Services {
    fn state(&mut self) -> Step<State>;
    /// Keeps the service from starting, also by itself after a failure, until it is
    /// configured again.
    fn hold(&mut self) -> Step;
    /// Creates the service, or sets the one there is as it must be.
    fn configure(&mut self) -> Step;
    fn delete(&mut self) -> Step;
    /// Starts it and waits until it runs.
    fn start(&mut self) -> Step;
    /// Stops it and waits until it has stopped.
    fn stop(&mut self) -> Step;
}

const ADMINISTRATOR: &str = "Run this command as administrator. Nothing was changed.";

/// Installs, or installs over what is there. A service that was running runs again; one that
/// was not is started only with `start`. Returns what to tell the user.
pub(crate) fn install(
    disk: &mut impl Disk,
    services: &mut impl Services,
    elevated: bool,
    start: bool,
) -> Step<Vec<String>> {
    if !elevated {
        return Err(ADMINISTRATOR.into());
    }
    disk.lock()?;
    let before = services.state()?;
    disk.open_sources()?;
    let mut told = Vec::new();
    for folder in [Folder::Program, Folder::Data] {
        told.extend(disk.prepare(folder)?);
    }
    // Everything that can be done while the old version still runs.
    for program in PROGRAMS {
        match disk.stage(program) {
            Ok(lines) => told.extend(lines),
            Err(error) => {
                disk.finish();
                return Err(error);
            }
        }
    }
    let mut switched = Vec::new();
    let done = replace(disk, services, before, start, &mut switched, &mut told);
    if let Err(error) = done {
        let kept = go_back(disk, services, before, &switched);
        return Err(kept.into_iter().fold(error, |all, more| all + "\n" + &more));
    }
    told.extend(disk.finish());
    Ok(told)
}

/// Stops the service and keeps it stopped. It is waited for first while it can still start by
/// itself at the next start of Windows: it is held only for the short time that follows.
fn quiet(services: &mut impl Services) -> Step {
    services.stop()?;
    services.hold()?;
    // Windows may have started it again in between, after a failure.
    services.stop()
}

/// From the stop of the old version to the start of the new one.
fn replace(
    disk: &mut impl Disk,
    services: &mut impl Services,
    before: State,
    start: bool,
    switched: &mut Vec<Program>,
    told: &mut Vec<String>,
) -> Step {
    if before != State::Absent {
        quiet(services)?;
    }
    for program in PROGRAMS {
        disk.switch_in(program)?;
        switched.push(program);
    }
    // Without the rules everything else still protects.
    if let Err(error) = disk.grant_rules() {
        told.push(format!(
            "warning: the analyzer cannot read the YARA rules: {error}"
        ));
    }
    services.configure()?;
    if (before == State::Active || start)
        && let Err(error) = services.start()
    {
        // With no earlier version there is nothing to go back to: what is there stays, to be
        // looked into.
        if before == State::Absent {
            switched.clear();
            disk.finish();
            return Err(format!(
                "installed, but the service did not start: {error}\nSee the log in the data \
                 folder and the Application event log."
            ));
        }
        return Err(format!("the new version did not start: {error}"));
    }
    Ok(())
}

/// Puts back what was there. Returns what could not be.
fn go_back(
    disk: &mut impl Disk,
    services: &mut impl Services,
    before: State,
    switched: &[Program],
) -> Vec<String> {
    let mut failed = Vec::new();
    // A first installation that failed to start is kept whole.
    if before == State::Absent && switched.is_empty() {
        disk.finish();
        return failed;
    }
    // The new version may be starting or running: nothing is moved until it has ended.
    let there = services.state() != Ok(State::Absent);
    let mut ended = true;
    if there
        && !switched.is_empty()
        && let Err(error) = quiet(services)
    {
        ended = false;
        failed.push(format!(
            "the new version is left in place, as the service cannot be stopped: {error}\n\
             Run install again."
        ));
    }
    if ended {
        for &program in switched.iter().rev() {
            if let Err(error) = disk.switch_back(program) {
                failed.push(format!(
                    "{} could not be put back: {error}",
                    program.file_name()
                ));
            }
        }
    }
    if before == State::Absent {
        if ended
            && there
            && let Err(error) = services.delete()
        {
            failed.push(format!("the new service could not be removed: {error}"));
        }
    } else if let Err(error) = services.configure() {
        failed.push(format!(
            "the service could not be set up again: {error}\nRun install again."
        ));
    }
    disk.finish();
    if before == State::Active
        && ended
        && let Err(error) = services.start()
    {
        failed.push(format!(
            "the service could not be started again: {error}\nRun install again."
        ));
    }
    failed
}

/// What an uninstall removes beside the programs and the service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Remove {
    pub data: bool,
    /// Also when there are files in quarantine, which are then lost.
    pub quarantine: bool,
}

/// Refuses to delete the data when it is not to be deleted.
fn may_delete(disk: &mut impl Disk, remove: Remove) -> Step {
    match disk.data()? {
        Data::Foreign => Err(
            "the data folder was not made by this program or is open to others: \
             it is not deleted"
                .into(),
        ),
        Data::Ours { quarantined } if quarantined > 0 && !remove.quarantine => {
            let files = if quarantined == 1 { "file" } else { "files" };
            Err(format!(
                "{quarantined} {files} in quarantine would be lost: the data is not deleted. \
                 Restore them first, or add --delete-quarantine-too."
            ))
        }
        Data::Missing | Data::Ours { .. } => Ok(()),
    }
}

pub(crate) fn uninstall(
    disk: &mut impl Disk,
    services: &mut impl Services,
    elevated: bool,
    remove: Remove,
) -> Step<Vec<String>> {
    if !elevated {
        return Err(ADMINISTRATOR.into());
    }
    disk.lock()?;
    if remove.data {
        may_delete(disk, remove)?;
    }
    if services.state()? != State::Absent {
        if let Err(error) = quiet(services) {
            // As it was, but perhaps held: nothing else has changed.
            let _ = services.configure();
            return Err(error);
        }
        services.delete()?;
    }
    let mut told = disk.remove_programs()?;
    if remove.data {
        // Looked at again: the service may have put a file in quarantine while it stopped.
        may_delete(disk, remove)
            .map_err(|error| format!("the service and the programs are removed, but {error}"))?;
        disk.remove_data()?;
        told.push("the data and the quarantine are deleted".into());
    } else {
        told.push("the data and the quarantine are kept".into());
    }
    Ok(told)
}

const NOT_INSTALLED: &str = "Tripwarden is not installed as a service.";

pub(crate) fn start(services: &mut impl Services, elevated: bool) -> Step<Vec<String>> {
    if !elevated {
        return Err(ADMINISTRATOR.into());
    }
    if services.state()? == State::Absent {
        return Err(NOT_INSTALLED.into());
    }
    services.start()?;
    Ok(vec!["the service is running".into()])
}

pub(crate) fn stop(services: &mut impl Services, elevated: bool) -> Step<Vec<String>> {
    if !elevated {
        return Err(ADMINISTRATOR.into());
    }
    match services.state()? {
        State::Absent => return Err(NOT_INSTALLED.into()),
        State::Stopped => {}
        State::Active => services.stop()?,
    }
    Ok(vec!["the service is stopped".into()])
}

#[cfg(test)]
mod tests;
