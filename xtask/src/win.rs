//! The few Win32 calls the benchmarks need: elevation, system CPU times and Ctrl+C.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetSystemTimes, OpenProcessToken};
use windows_sys::core::BOOL;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid Win32 handle exclusively owned by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Returns `true` when the current process runs with an elevated administrator token.
pub fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: queries the current process pseudo-handle for a read-only token; closed by OwnedHandle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return false;
    }
    let _guard = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut return_len: u32 = 0;
    // SAFETY: `token` has TOKEN_QUERY access and `elevation` matches `TokenElevation`'s layout.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

/// `[idle, kernel, user]` times of all processors; kernel time includes idle time.
pub fn system_times() -> Option<[u64; 3]> {
    let mut times = [FILETIME::default(); 3];
    let [idle, kernel, user] = &mut times;
    // SAFETY: the three pointers refer to distinct, writable FILETIME values.
    let ok = unsafe { GetSystemTimes(idle, kernel, user) };
    (ok != 0).then(|| {
        times.map(|time| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime))
    })
}

/// Keeps Ctrl+C from ending this process at once, so that the guards can clean up.
pub fn catch_interrupts() -> Result<(), String> {
    // SAFETY: the handler has the required signature and only touches an atomic.
    let ok = unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) };
    if ok == 0 {
        return Err("failed to install the Ctrl+C handler".to_owned());
    }
    Ok(())
}

pub fn check_interrupted() -> Result<(), String> {
    if INTERRUPTED.load(Ordering::Acquire) {
        return Err("interrupted".to_owned());
    }
    Ok(())
}

unsafe extern "system" fn on_console_event(event: u32) -> BOOL {
    INTERRUPTED.store(true, Ordering::Release);
    if event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT {
        // Windows ends the process when this returns: give the main thread time to clean up.
        thread::sleep(Duration::from_secs(5));
    }
    1
}
