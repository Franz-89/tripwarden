//! `tripwarden-ui.exe`: the window, with `--tray` the icon beside the clock, and with `--decide`
//! the question before something is changed.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows_only::main()
}

#[cfg(windows)]
mod windows_only {
    use std::process::ExitCode;
    use tripwarden_ui::{
        Asker, Live, Service, Tray, TrayHandle, Waker, Window,
        args::{self, Goal, Mode},
        decide::{self, End, Look},
        instance,
        preferences::{self, Preferences},
        view::Decision,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };

    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    pub fn main() -> ExitCode {
        // DirectWrite is loaded when the window first needs it: from Windows, never from the
        // folder of this program. The icon never needs it.
        // SAFETY: The call only sets where this process looks for libraries.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
        let done = match args::parse(std::env::args_os().skip(1)) {
            Some(Mode::Window(goal)) => window(goal),
            Some(Mode::Tray) => tray(),
            Some(Mode::Decide(decision)) => return decide(decision),
            None => return ExitCode::from(2),
        };
        match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        }
    }

    fn window(goal: Goal) -> Result {
        let Some(_first) = instance::only_window(goal) else {
            return Ok(());
        };
        let folder = preferences::folder();
        let known = folder.as_deref().map(Preferences::read).unwrap_or_default();
        let waker = Waker::default();
        let live = Live::window(
            Service::installed(),
            waker.clone(),
            folder.clone(),
            Asker::installed(),
        )?;
        let window = Window {
            title: "Tripwarden".into(),
            placement: known.placement,
            waker,
            goal,
        };
        let last = window.run(Box::new(live))?;
        if let (Some(folder), Some(_)) = (folder, last) {
            Preferences::change(&folder, |now| now.placement = last)?;
        }
        Ok(())
    }

    fn tray() -> Result {
        let Some(_first) = instance::only_tray() else {
            return Ok(());
        };
        let handle = TrayHandle::default();
        let live = Live::tray(Service::installed(), handle.clone(), preferences::folder())?;
        let tray = Tray {
            view: live.tray_view(),
            handle,
            program: std::env::current_exe()?,
        };
        tray.run(Box::new(live))?;
        Ok(())
    }

    /// In a process of its own, that the window starts as an administrator. 3 when the user did
    /// not want it.
    fn decide(decision: Decision) -> ExitCode {
        if !decide::is_elevated() {
            return ExitCode::FAILURE;
        }
        match decide::run(Service::installed(), decision, Look::chosen()) {
            Ok(End::Done) => ExitCode::SUCCESS,
            Ok(End::Cancelled) => ExitCode::from(3),
            Ok(End::Failed) | Err(_) => ExitCode::FAILURE,
        }
    }
}
