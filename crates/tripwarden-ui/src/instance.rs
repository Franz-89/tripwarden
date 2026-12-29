// From RustTaskManager, by the same author and under the same licence.
//! One window and one tray icon for each session of Windows.
//!
//! This keeps things tidy, it is not a defence: a program of the same user can take these names,
//! as it can close our window. It gains nothing else, because all it can say is a number.
use crate::args::Goal;
use std::{
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM,
        WPARAM,
    },
    System::Threading::CreateMutexW,
    UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, ChangeWindowMessageFilterEx, FindWindowW,
        GetWindowThreadProcessId, MSGFLT_ALLOW, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_APP,
    },
};

/// From a second start to the window that is already open. It answers 1 when it obeys.
pub(crate) const COME_FORWARD: u32 = WM_APP + 6;

/// Set by tests, so that they never meet the copy that the user runs.
const SCOPE: &str = "TRIPWARDEN_UI_SCOPE";
/// How long the first copy may take to have a window that answers.
const PATIENCE: Duration = Duration::from_secs(8);
const PAUSE: Duration = Duration::from_millis(40);
const ANSWER_MS: u32 = 2_000;

/// While it lives, no other copy is the first one.
pub struct Instance {
    /// Null when Windows gave none: better a second copy than none at all.
    mutex: HANDLE,
}

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.mutex.is_null() {
            // SAFETY: The handle is live and belongs to this guard.
            unsafe { CloseHandle(self.mutex) };
        }
    }
}

/// For the program that is about to open the window. `None` when another copy has it: it was
/// brought to the front and shows `goal`, so there is nothing left to do.
pub fn only_window(goal: Goal) -> Option<Instance> {
    let start = Instant::now();
    loop {
        if let Some(instance) = claim(&mutex_name("Window")) {
            return Some(instance);
        }
        if bring_forward(goal) {
            return None;
        }
        if start.elapsed() > PATIENCE {
            // The first copy is stuck: the user asked to see something.
            return Some(Instance { mutex: null_mut() });
        }
        thread::sleep(PAUSE);
    }
}

/// For the program that is about to add the icon; `None` when another copy did.
pub fn only_tray() -> Option<Instance> {
    claim(&mutex_name("Tray"))
}

fn mutex_name(mode: &str) -> Vec<u16> {
    // `Local` is the session of the user.
    name(&format!("Local\\Tripwarden.{mode}"))
}

/// A name for Windows, with the scope of the tests if there is one, and its terminator.
pub(crate) fn name(base: &str) -> Vec<u16> {
    let scope = std::env::var(SCOPE).ok();
    let name = scoped(base, scope.as_deref());
    name.encode_utf16().chain([0]).collect()
}

fn scoped(base: &str, scope: Option<&str>) -> String {
    let plain = |scope: &&str| {
        let mut bytes = scope.bytes();
        (1..=32).contains(&scope.len())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    match scope.filter(plain) {
        Some(scope) => format!("{base}.{scope}"),
        None => base.into(),
    }
}

/// The class of the window, which a second start looks for.
pub(crate) fn window_class() -> Vec<u16> {
    name("Tripwarden.Window")
}

fn claim(name: &[u16]) -> Option<Instance> {
    // SAFETY: The name is terminated. The last error is the one of this call.
    let (mutex, error) = unsafe { (CreateMutexW(null(), 0, name.as_ptr()), GetLastError()) };
    let instance = Instance { mutex };
    // The mutex of a copy with more privileges cannot even be opened, but it is there.
    let taken = if mutex.is_null() {
        error == ERROR_ACCESS_DENIED
    } else {
        error == ERROR_ALREADY_EXISTS
    };
    (!taken).then_some(instance)
}

fn bring_forward(goal: Goal) -> bool {
    let class = window_class();
    let (wparam, lparam) = message(goal);
    let (mut process, mut answer) = (0, 0);
    // SAFETY: The class is terminated, the outputs are writable and the message has no pointers.
    // The window may go away at any time: then the calls fail.
    unsafe {
        let window = FindWindowW(class.as_ptr(), null());
        if window.is_null() {
            return false;
        }
        // This start came from the user, so it may give away the right to be in front.
        GetWindowThreadProcessId(window, &mut process);
        AllowSetForegroundWindow(process);
        SendMessageTimeoutW(
            window,
            COME_FORWARD,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG,
            ANSWER_MS,
            &mut answer,
        ) != 0
            && answer == 1
    }
}

fn message(goal: Goal) -> (WPARAM, LPARAM) {
    let number = goal.number();
    (number.unwrap_or(0) as WPARAM, number.is_some().into())
}

/// Any program can send the message: whatever is not a goal is `None`.
pub(crate) fn read_message(wparam: WPARAM, lparam: LPARAM) -> Option<Goal> {
    match lparam {
        0 => (wparam == 0).then_some(Goal::Front),
        1 => Goal::from_number(wparam as u64),
        _ => None,
    }
}

/// Lets programs with fewer privileges send `messages`, as Windows forbids when this one runs
/// as administrator.
pub(crate) fn let_in(window: HWND, messages: &[u32]) {
    for &message in messages {
        // SAFETY: The window belongs to this process, and no details are asked for.
        unsafe { ChangeWindowMessageFilterEx(window, message, MSGFLT_ALLOW, null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_makes_other_names_and_a_strange_one_does_not() {
        assert_eq!(scoped("Name", None), "Name");
        assert_eq!(scoped("Name", Some("test-7")), "Name.test-7");
        let long = "a".repeat(33);
        for strange in ["", " ", r"..\Global", "a.b", "a\0b", "è", &long] {
            assert_eq!(scoped("Name", Some(strange)), "Name");
        }
    }

    #[test]
    fn the_first_copy_wins_until_it_ends() {
        let name = |mode| {
            let name = format!("Local\\Tripwarden.Test.{}.{mode}", std::process::id());
            name.encode_utf16().chain([0]).collect::<Vec<_>>()
        };
        let first = claim(&name("a"));
        assert!(first.is_some());
        assert!(claim(&name("a")).is_none());
        assert!(claim(&name("b")).is_some());
        drop(first);
        assert!(claim(&name("a")).is_some());
    }

    #[test]
    fn a_message_is_a_goal_or_nothing() {
        for goal in [
            Goal::Front,
            Goal::Settings,
            Goal::finding(41).unwrap(),
            Goal::finding(i64::MAX as u64).unwrap(),
        ] {
            let (wparam, lparam) = message(goal);
            assert_eq!(read_message(wparam, lparam), Some(goal));
        }
        for (wparam, lparam) in [
            (1, 0),
            (usize::MAX, 0),
            (usize::MAX, 1),
            (1 << 63, 1),
            (41, 2),
            (41, -1),
            (0, isize::MIN),
        ] {
            assert_eq!(read_message(wparam, lparam), None);
        }
    }
}
