//! What installing, uninstalling, starting and stopping do, in which order, and how they go
//! back when a step fails. Nothing here touches the PC: that is for [`Disk`], [`Services`] and
//! [`Desktop`].

/// The programs that are installed, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    Service,
    Analyzer,
    /// The window and the icon beside the clock.
    Window,
}

pub(crate) const PROGRAMS: [Program; 3] = [Program::Service, Program::Analyzer, Program::Window];

impl Program {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Service => "tripwarden.exe",
            Self::Analyzer => "tripwarden-scan.exe",
            Self::Window => "tripwarden-ui.exe",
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
    /// Puts the copies in the place of the installed programs, all or none, keeping those.
    fn switch_in(&mut self) -> Step;
    /// Undoes [`Disk::switch_in`], for all or none.
    fn switch_back(&mut self) -> Step;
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

/// What an installation adds to Windows, beside its files and the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    /// The source of our messages in the event log.
    EventSource,
    /// The window in the Start menu of every user.
    Shortcut,
    /// The icon, started when a user signs in.
    Autostart,
}

/// What came of adding or removing a [`Part`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Changed,
    /// It was already so.
    Unchanged,
    /// Another has its place, which is named here: it was left alone.
    NotOurs(String),
}

/// What came of closing the windows and icons.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Closed {
    /// How many were closed.
    pub count: usize,
    /// Which could not be, and why.
    pub left: Option<String>,
    /// What to tell the user.
    pub told: Vec<String>,
}

/// What every user of the PC sees of an installation.
pub(crate) trait Desktop {
    /// Closes the icons and windows of the installed program in every session, and waits until
    /// their processes have ended.
    fn close(&mut self) -> Closed;
    /// Adds the part, never over something that is not ours.
    fn add(&mut self, part: Part) -> Step<Outcome>;
    /// Removes the part, only if it is ours.
    fn remove(&mut self, part: Part) -> Step<Outcome>;
}

const ADMINISTRATOR: &str = "Run this command as administrator. Nothing was changed.";
const COMES_BACK: &str =
    "the icons and windows of Tripwarden were closed: the icon starts again at the next sign in";

/// What to do after a failure. A second run finds the service stopped, and by itself leaves it so.
/// One that was stopped before this run may have run until an earlier one was interrupted, or an
/// administrator may have stopped or disabled it: only the user knows.
fn again(before: State) -> &'static str {
    match before {
        State::Active => "Run `install --start` again.",
        State::Stopped => {
            "Run `install --start` again, or `install` if the service is to stay stopped."
        }
        State::Absent => "Run `install` again.",
    }
}

/// The error, then what else there is to say.
fn lines(error: String, more: Vec<String>) -> String {
    more.into_iter().fold(error, |all, more| all + "\n" + &more)
}

/// Installs, or installs over what is there. A service that was running runs again; one that
/// was not is started only with `start`. Returns what to tell the user.
pub(crate) fn install(
    disk: &mut impl Disk,
    services: &mut impl Services,
    desktop: &mut impl Desktop,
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
    let closed = desktop.close();
    told.extend(closed.told);
    // A program that runs can be replaced: any user could otherwise prevent an upgrade.
    if let Some(left) = closed.left {
        told.push(format!(
            "warning: {left}. It is the old version until the next sign in"
        ));
    }
    let mut switched = false;
    let done = replace(disk, services, before, start, &mut switched, &mut told);
    if let Err(error) = done {
        let mut more = if error.kept {
            disk.finish();
            add_parts(desktop)
        } else {
            go_back(disk, services, before, switched)
        };
        if closed.count > 0 {
            more.push(COMES_BACK.into());
        }
        return Err(lines(error.text, more));
    }
    told.extend(disk.finish());
    told.extend(add_parts(desktop));
    // A power cut during an earlier run leaves a service that was running stopped.
    if before != State::Active && !start {
        told.push("the service is not running: start it with `tripwarden start`".into());
    }
    Ok(told)
}

/// Adds what is not in the folders, the autostart last: by then what it starts is there. The PC
/// is protected without any of it, so nothing here undoes an installation.
fn add_parts(desktop: &mut impl Desktop) -> Vec<String> {
    let mut told = Vec::new();
    let mut add = |part| {
        let without = match part {
            Part::EventSource => "the event log of Windows adds a line of its own to our messages",
            Part::Shortcut => "the window is not in the Start menu",
            Part::Autostart => "the icon does not start with Windows",
        };
        match desktop.add(part) {
            Ok(Outcome::Changed | Outcome::Unchanged) => return true,
            Ok(Outcome::NotOurs(place)) => told.push(format!(
                "warning: {place} is there and is not ours. It is left as it is: {without}"
            )),
            Err(error) => told.push(format!("warning: {error}: {without}")),
        }
        false
    };
    add(Part::EventSource);
    let shortcut = add(Part::Shortcut);
    let autostart = add(Part::Autostart);
    if shortcut {
        told.push("the window is in the Start menu, as Tripwarden".into());
    }
    if autostart {
        // Started from here it would have the rights of an administrator.
        told.push(
            "the icon beside the clock is not started now: it starts for each user at the next \
             sign in"
                .into(),
        );
    }
    told
}

/// Removes the part. Whether it was there and is gone.
fn remove_part(desktop: &mut impl Desktop, part: Part, told: &mut Vec<String>) -> bool {
    match desktop.remove(part) {
        Ok(outcome) => {
            if let Outcome::NotOurs(place) = &outcome {
                told.push(format!("{place} is not ours: it is left alone"));
            }
            outcome == Outcome::Changed
        }
        Err(error) => {
            told.push(format!("warning: {error}"));
            false
        }
    }
}

/// Why an installation did not end as asked.
struct Failure {
    text: String,
    /// What is there stays, to be looked into.
    kept: bool,
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self { text, kept: false }
    }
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
    switched: &mut bool,
    told: &mut Vec<String>,
) -> Result<(), Failure> {
    if before != State::Absent {
        quiet(services)?;
    }
    disk.switch_in()?;
    *switched = true;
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
        // With no earlier version there is nothing to go back to.
        if before == State::Absent {
            return Err(Failure {
                text: format!(
                    "installed, but the service did not start: {error}\nSee the log in the data \
                     folder and the Application event log."
                ),
                kept: true,
            });
        }
        return Err(format!("the new version did not start: {error}").into());
    }
    Ok(())
}

/// Puts back what was there. Returns what could not be.
fn go_back(
    disk: &mut impl Disk,
    services: &mut impl Services,
    before: State,
    switched: bool,
) -> Vec<String> {
    let mut failed = Vec::new();
    if before == State::Absent && !switched {
        disk.finish();
        return failed;
    }
    // The new version may be starting or running: nothing is moved until it has ended.
    let there = services.state() != Ok(State::Absent);
    let mut ended = true;
    if there
        && switched
        && let Err(error) = quiet(services)
    {
        ended = false;
        failed.push(format!(
            "the new version is left in place, as the service cannot be stopped: {error}\n{}",
            again(before)
        ));
    }
    if ended
        && switched
        && let Err(error) = disk.switch_back()
    {
        failed.push(format!(
            "the programs could not be put back: {error}\n{}",
            again(before)
        ));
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
            "the service could not be set up again: {error}\n{}",
            again(before)
        ));
    }
    disk.finish();
    if before == State::Active
        && ended
        && let Err(error) = services.start()
    {
        failed.push(format!(
            "the service could not be started again: {error}\n{}",
            again(before)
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

/// Puts the service, and the autostart when it was removed, back as they were: the programs
/// are still there. Returns what could not be.
fn stay(
    services: &mut impl Services,
    desktop: &mut impl Desktop,
    before: State,
    autostart: bool,
) -> Vec<String> {
    let mut failed = Vec::new();
    // It may be held.
    if let Err(error) = services.configure() {
        failed.push(format!("the service could not be set up again: {error}"));
    } else if before == State::Active {
        if services.state() != Ok(State::Stopped) {
            // Nothing can start it before it has ended, which may be long after this.
            failed.push(
                "the service may still be stopping: if it is stopped later, start it with \
                 `tripwarden start`"
                    .into(),
            );
        } else if let Err(error) = services.start() {
            failed.push(format!(
                "the service could not be started again: {error}\nStart it with `tripwarden start`."
            ));
        }
    }
    if autostart && let Err(error) = desktop.add(Part::Autostart) {
        failed.push(format!("the icon does not start with Windows: {error}"));
    }
    failed
}

pub(crate) fn uninstall(
    disk: &mut impl Disk,
    services: &mut impl Services,
    desktop: &mut impl Desktop,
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
    let state = services.state()?;
    let mut told = Vec::new();
    // First, so that no sign in starts the icon while the programs go.
    let autostart = remove_part(desktop, Part::Autostart, &mut told);
    let closed = desktop.close();
    told.extend(closed.told);
    // A program in use can still be removed: Windows deletes it at its next start.
    if let Some(left) = closed.left {
        told.push(format!("warning: {left}. It runs until its user signs out"));
    }
    if state != State::Absent
        && let Err(error) = quiet(services).and_then(|()| services.delete())
    {
        let mut more = stay(services, desktop, state, autostart);
        if closed.count > 0 && autostart {
            more.push(COMES_BACK.into());
        }
        return Err(lines(error, more));
    }
    remove_part(desktop, Part::Shortcut, &mut told);
    remove_part(desktop, Part::EventSource, &mut told);
    told.extend(disk.remove_programs()?);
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
