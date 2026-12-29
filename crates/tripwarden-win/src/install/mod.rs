//! Tripwarden as a service of Windows: installing it, removing it, starting and stopping it,
//! and running as it.
//!
//! What to do, and how to go back, is decided in `flow`, `wait` and `supervise`, which touch
//! nothing; `files`, `scm`, `parts`, `shortcut`, `closing` and `host` do it.

mod closing;
mod files;
mod flow;
mod host;
mod parts;
mod requests;
mod scm;
mod shortcut;
mod supervise;
mod wait;

#[cfg(test)]
mod machine;

use std::io;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

pub use files::{DATA_FOLDER_SDDL, grant_rules};
pub use flow::Remove;
pub use host::{Hosted, host};
pub use parts::EVENT_ID;

use closing::Windows;
use files::Files;
use flow::Program;
use parts::{LocalMachine, Parts};
use scm::Scm;

/// The name of the folders below those of Windows.
const FOLDER: &str = "Tripwarden";

/// A folder of the PC as Windows has it, not as the environment tells it.
fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut text = ptr::null_mut();
    // SAFETY: the identifier is valid; `text` receives a string freed below.
    let status = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut text) };
    let path = (status >= 0).then(|| {
        let mut length = 0;
        // SAFETY: the string is NUL-terminated.
        unsafe {
            while *text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        }
    });
    // SAFETY: allocated by the call above, or null.
    unsafe { CoTaskMemFree(text.cast()) };
    path.map(PathBuf::from)
        .ok_or_else(|| io::Error::other(format!("a folder of Windows is unknown: {status:#010x}")))
}

/// The data folder of the installed service.
pub fn data_folder() -> io::Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramData)?.join(FOLDER))
}

type ThisPc = (Files, Scm, Parts<LocalMachine, Windows>);

fn this_pc(running: &Path) -> Result<ThisPc, String> {
    let failed = |error: io::Error| error.to_string();
    let program = known_folder(&FOLDERID_ProgramFiles)
        .map_err(failed)?
        .join(FOLDER);
    let scm = Scm::new(program.join(Program::Service.file_name()));
    let parts = Parts {
        window: program.join(Program::Window.file_name()),
        start_menu: known_folder(&FOLDERID_CommonPrograms).ok(),
        registry: LocalMachine,
        processes: Windows::new(program.clone()),
    };
    let files = Files::new(
        running.to_owned(),
        program,
        data_folder().map_err(failed)?,
        requests::delete_at_restart,
    );
    Ok((files, scm, parts))
}

/// Installs the programs beside `running`, the path of this one, or installs them over an
/// earlier version. Returns what to tell the user.
pub fn install(running: &Path, elevated: bool, start: bool) -> Result<Vec<String>, String> {
    let (mut files, mut scm, mut parts) = this_pc(running)?;
    flow::install(&mut files, &mut scm, &mut parts, elevated, start)
}

/// Removes the service, the programs and what Windows shows of them, and the data only when
/// asked.
pub fn uninstall(elevated: bool, remove: Remove) -> Result<Vec<String>, String> {
    let (mut files, mut scm, mut parts) = this_pc(Path::new(""))?;
    flow::uninstall(&mut files, &mut scm, &mut parts, elevated, remove)
}

pub fn start(elevated: bool) -> Result<Vec<String>, String> {
    flow::start(&mut this_pc(Path::new(""))?.1, elevated)
}

pub fn stop(elevated: bool) -> Result<Vec<String>, String> {
    flow::stop(&mut this_pc(Path::new(""))?.1, elevated)
}
