//! The real program, away from the copy that the user runs.
#![cfg(windows)]
use std::{
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

/// A name for the mutexes and the window, and a folder for what is remembered.
struct Place {
    scope: String,
    folder: PathBuf,
}

impl Place {
    fn new(name: &str) -> Self {
        let scope = format!("test-{name}-{}", std::process::id());
        let folder = std::env::temp_dir().join(&scope);
        std::fs::create_dir_all(&folder).unwrap();
        Self { scope, folder }
    }

    fn start(&self, arguments: &[&str]) -> Running {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tripwarden-ui"));
        command.args(arguments);
        command.env("TRIPWARDEN_UI_SCOPE", &self.scope);
        command.env("LOCALAPPDATA", &self.folder);
        Running(command.spawn().unwrap())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

struct Running(Child);

impl Running {
    /// The exit code, if it ends in time.
    fn end(&mut self, time: Duration) -> Option<i32> {
        let start = Instant::now();
        while start.elapsed() < time {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.code();
            }
            thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const LONG: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(1500);

#[test]
fn unknown_arguments_are_refused_before_anything_opens() {
    let place = Place::new("refused");
    for refused in [
        // Never one with good words: it would ask the service of this PC.
        &["--decide", "act", "12", "7", "x"][..],
        &["--decide"],
        &["--finding"],
        &["--finding", "x"],
        &["--tray", "--finding", "1"],
        &["C:\\"],
    ] {
        assert_eq!(place.start(refused).end(LONG), Some(2), "{refused:?}");
    }
}

#[test]
#[ignore = "opens a window for a few seconds"]
fn a_second_window_gives_way_to_the_first() {
    let place = Place::new("window");
    let mut first = place.start(&[]);
    // At once: the first has no window yet.
    for arguments in [&["--finding", "7"][..], &[], &["--finding", "0"]] {
        assert_eq!(place.start(arguments).end(LONG), Some(0), "{arguments:?}");
    }
    assert_eq!(first.end(SHORT), None);
    // Another user of the name, elsewhere, is not disturbed.
    assert_eq!(Place::new("other").start(&[]).end(SHORT), None);
}

#[test]
#[ignore = "adds an icon beside the clock for a few seconds"]
fn a_second_icon_leaves_and_the_window_is_apart() {
    let place = Place::new("tray");
    let mut first = place.start(&["--tray"]);
    assert_eq!(first.end(SHORT), None);
    assert_eq!(place.start(&["--tray"]).end(LONG), Some(0));
    assert_eq!(place.start(&[]).end(SHORT), None);
    assert_eq!(first.end(SHORT), None);
}
