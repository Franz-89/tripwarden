//! The choices with pretended processes; then with programs that these tests start, in folders
//! of their own. No other process of this PC is closed: none runs from those folders.

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;

use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, MSG,
    PostQuitMessage, RegisterClassW, WM_DESTROY, WNDCLASSW, WS_POPUP,
};

use super::super::requests;
use super::*;
use crate::autostart::registry::wide;

/// How a pretended process takes being closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    /// It has a window here and closes when asked.
    Polite,
    /// It has a window here and does nothing when asked.
    Deaf,
    /// In another session: it can only be ended.
    Elsewhere,
    /// Held by a debugger, for one.
    Stuck,
}

#[derive(Default)]
struct Pretended {
    /// Those found at each look; the last list is empty for ever.
    looks: Vec<Vec<Manner>>,
    unknown: Vec<u32>,
    asked: usize,
    ended: Vec<Manner>,
}

impl Processes for Pretended {
    type Process = Manner;

    fn find(&mut self) -> Step<Found<Manner>> {
        let ours = if self.looks.is_empty() {
            Vec::new()
        } else {
            self.looks.remove(0)
        };
        Ok(Found {
            ours,
            unknown: self.unknown.clone(),
        })
    }

    fn id(&self, process: &Manner) -> u32 {
        if *process == Manner::Stuck { 41 } else { 7 }
    }

    fn ask(&mut self, process: &Manner) -> bool {
        let here = matches!(process, Manner::Polite | Manner::Deaf);
        self.asked += usize::from(here);
        here
    }

    fn end(&mut self, process: &Manner) {
        self.ended.push(*process);
    }

    fn ended(&mut self, process: &Manner, _within: Duration) -> bool {
        match process {
            Manner::Polite => true,
            Manner::Stuck => false,
            other => self.ended.contains(other),
        }
    }
}

#[test]
fn those_that_can_be_asked_are_asked_and_the_others_ended() {
    let mut processes = Pretended {
        looks: vec![vec![Manner::Polite, Manner::Deaf, Manner::Elsewhere]],
        ..Pretended::default()
    };
    let closed = close(&mut processes);
    assert_eq!(closed.count, 3);
    assert!(closed.told.is_empty(), "{:?}", closed.told);
    assert_eq!(processes.asked, 2);
    assert_eq!(processes.ended, [Manner::Elsewhere, Manner::Deaf]);
}

#[test]
fn nothing_running_is_nothing_to_tell() {
    assert_eq!(close(&mut Pretended::default()), Closed::default());
}

#[test]
fn one_that_does_not_end_is_named_and_the_others_are_closed() {
    // It is found again at each look.
    let mut processes = Pretended {
        looks: vec![
            vec![Manner::Stuck, Manner::Polite],
            vec![Manner::Stuck, Manner::Elsewhere],
            vec![Manner::Stuck],
        ],
        ..Pretended::default()
    };
    let closed = close(&mut processes);
    let left = closed.left.unwrap();
    assert!(left.contains("tripwarden-ui.exe (process 41)"), "{left}");
    assert_eq!(closed.count, 2);
    assert!(closed.told.is_empty(), "{:?}", closed.told);
}

#[test]
fn a_program_that_starts_ours_again_and_again_stops_nothing() {
    let mut processes = Pretended {
        looks: vec![vec![Manner::Elsewhere]; 100],
        ..Pretended::default()
    };
    let closed = close(&mut processes);
    assert_eq!(closed.count, ROUNDS);
    assert!(closed.told[0].contains("again"), "{:?}", closed.told);
}

#[test]
fn one_that_cannot_be_looked_at_is_told_and_stops_nothing() {
    let mut processes = Pretended {
        unknown: vec![7, 8],
        ..Pretended::default()
    };
    let closed = close(&mut processes);
    assert_eq!(closed.count, 0);
    assert!(closed.told[0].contains("process 7"), "{:?}", closed.told);
}

#[test]
fn only_the_folder_of_the_programs_counts() {
    let folder = Folder::new(
        r"C:\Program Files\Tripwarden",
        Some(r"C:\PROGRA~1\TRIPWA~1"),
    );
    for ours in [
        r"C:\Program Files\Tripwarden\tripwarden-ui.exe",
        r"c:\program files\TRIPWARDEN\Tripwarden-UI.exe",
        r"C:\PROGRA~1\Tripwarden\tripwarden-ui.exe",
        r"C:\Program Files\tripwa~1\TRIPWA~3.EXE",
        // Replaced while it ran.
        r"C:\Program Files\Tripwarden\tripwarden-ui.exe.old-1-0",
    ] {
        assert!(folder.holds(ours), "{ours}");
    }
    for other in [
        r"C:\Users\user\Downloads\tripwarden-ui.exe",
        r"C:\Program Files\Tripwarden.set-aside-1-0\tripwarden-ui.exe",
        r"C:\Program Files\Tripwarden2\tripwarden-ui.exe",
        r"C:\Program Files\TRIPWA~2\tripwarden-ui.exe",
        r"C:\Program Files\Tripwarden\below\tripwarden-ui.exe",
        r"C:\Users\user\Program Files\Tripwarden\tripwarden-ui.exe",
        r"D:\Program Files\Tripwarden\tripwarden-ui.exe",
        r"\\server\share\Program Files\Tripwarden\tripwarden-ui.exe",
        "tripwarden-ui.exe",
        "",
    ] {
        assert!(!folder.holds(other), "{other}");
    }
    // Where Windows makes no short names.
    let folder = Folder::new(r"C:\Program Files\Tripwarden", None);
    assert!(folder.holds(r"C:\Program Files\Tripwarden\tripwarden-ui.exe"));
    assert!(!folder.holds(r"C:\PROGRA~1\Tripwarden\tripwarden-ui.exe"));
}

/// The probe of the sandbox, which `cargo test` builds, under the name of our program.
fn start(folder: &Path) -> Child {
    let test = std::env::current_exe().unwrap();
    let probe = test
        .ancestors()
        .map(|folder| folder.join("examples/sandbox_probe.exe"))
        .find(|path| path.is_file())
        .expect("the probe is built by `cargo test` without a target filter");
    let program = folder.join(Program::Window.file_name());
    fs::copy(probe, &program).unwrap();
    let _starting = crate::starting_programs();
    Command::new(program)
        .arg("wait")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn running_programs_are_closed_only_in_our_folder() {
    let root = std::env::temp_dir().join(format!("tripwarden-closing-{}", std::process::id()));
    let (ours, other) = (root.join("Tripwarden"), root.join("Downloads"));
    fs::create_dir_all(&other).unwrap();
    // As the installation makes it: open to nobody but administrators.
    requests::create_folder(&ours, files::PROGRAM_FOLDER_SDDL).unwrap();
    let mut running = [start(&ours), start(&ours.join("..").join("Downloads"))];

    let mut processes = Windows::new(ours.clone());
    let closed = close(&mut processes);
    let first = running[0].try_wait().unwrap();
    let second = running[1].try_wait().unwrap();
    // A folder where others may write is not ours, whatever its path.
    let foreign = close(&mut Windows::new(other));
    let third = running[1].try_wait().unwrap();
    for child in &mut running {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&root);
    assert_eq!(closed.count, 1, "{:?}", closed.told);
    assert!(first.is_some());
    assert!(second.is_none());
    assert_eq!(foreign.count, 0);
    assert!(third.is_none());
}

unsafe extern "system" fn window_proc(window: HWND, message: u32, w: usize, l: LPARAM) -> isize {
    // SAFETY: the arguments are those Windows gave to this callback.
    unsafe {
        if message == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        DefWindowProcW(window, message, w, l)
    }
}

/// A hidden window, as the one of the icon, until it is closed.
fn window(class: &str, made: &mpsc::Sender<usize>) {
    let class = wide(class);
    let description = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    // SAFETY: the class and its name live until the end of the loop, on the thread of the
    // window.
    unsafe {
        RegisterClassW(&description);
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        made.send(window as usize).unwrap();
        let mut message = MSG::default();
        while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
        DestroyWindow(window);
    }
}

#[test]
fn a_hidden_window_of_ours_is_asked_to_close_and_others_are_not() {
    let (made, windows) = mpsc::channel();
    let own = format!("Tripwarden.Test.{}", std::process::id());
    let sender = made.clone();
    let ours = thread::spawn(move || window(&own, &sender));
    assert_ne!(windows.recv().unwrap(), 0);
    let other = format!("Other.Tripwarden.{}", std::process::id());
    let others = thread::spawn(move || window(&other, &made));
    let left = windows.recv().unwrap();
    assert_ne!(left, 0);

    assert!(ask(std::process::id()));
    ours.join().unwrap();
    // Nothing is left to be asked, and the other window is still there.
    assert!(!ask(std::process::id()));
    assert!(!others.is_finished());
    // SAFETY: a message without pointers to a window of this test.
    unsafe { PostMessageW(left as HWND, WM_CLOSE, 0, 0) };
    others.join().unwrap();
}
