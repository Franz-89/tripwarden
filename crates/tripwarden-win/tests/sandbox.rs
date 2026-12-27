//! What a program started in the sandbox can and cannot do.

#![cfg(windows)]

mod common;

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use common::{Folder, probe};
use tripwarden_win::sandbox::{self, Sandboxed};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::System::Pipes::CreatePipe;

const LIMIT: Duration = Duration::from_secs(20);

fn start(folder: &Folder, args: &[&str]) -> Sandboxed {
    let program = folder.copy(&probe());
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    sandbox::start(&program, &args).unwrap()
}

/// Runs the probe to its end and returns what it printed.
fn run(args: &[&str]) -> String {
    let folder = Folder::shared();
    let mut child = start(&folder, args);
    assert_eq!(child.wait(LIMIT), Some(0), "{args:?}");
    let mut text = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn network_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = listener.local_addr().unwrap().to_string();
    // The second address is reserved for documentation: nothing answers there.
    for address in [local.as_str(), "192.0.2.1:9"] {
        let answer = run(&["connect", address]);
        assert!(answer.starts_with("refused"), "{address}: {answer}");
        assert!(!answer.contains("TimedOut"), "{address}: {answer}");
    }
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err());
}

#[test]
fn a_file_of_the_user_cannot_be_read() {
    let private = Folder::private();
    let secret = private.file("secret.txt", b"mine");
    assert_eq!(std::fs::read(&secret).unwrap(), b"mine");
    let answer = run(&["read", secret.to_str().unwrap()]);
    assert_eq!(answer.trim(), "refused PermissionDenied");
}

#[test]
fn what_is_open_to_all_app_containers_is_closed_to_it() {
    let folder = Folder::private();
    folder.grant("S-1-15-2-1");
    let file = folder.file("for-all-packages.txt", b"x");
    let answer = run(&["read", file.to_str().unwrap()]);
    assert_eq!(answer.trim(), "refused PermissionDenied");
    // The same program reads the same file once its own identifier is granted.
    folder.grant(&sandbox::container_sid().unwrap());
    let file = folder.file("for-this-one.txt", b"x");
    assert_eq!(run(&["read", file.to_str().unwrap()]).trim(), "done");
}

#[test]
fn nothing_can_be_created_where_it_starts() {
    assert_eq!(run(&["create"]).trim(), "refused PermissionDenied");
}

#[test]
fn a_child_process_is_refused() {
    let shell = std::env::var("ComSpec").unwrap();
    let answer = run(&["spawn", &shell]);
    assert!(answer.starts_with("refused"), "{answer}");
}

#[test]
fn memory_above_the_limit_is_refused() {
    assert!(run(&["allocate", "200"]).starts_with("done"));
    assert_eq!(run(&["allocate", "320"]).trim(), "refused");
}

#[test]
fn the_environment_of_the_caller_is_not_passed_on() {
    let names = run(&["environment"]).to_ascii_uppercase();
    assert!(!names.contains("PATH"), "{names}");
    assert!(!names.contains("USERNAME"), "{names}");
    assert!(!names.contains("CARGO"), "{names}");
}

#[test]
fn a_handle_the_caller_made_inheritable_stays_outside() {
    let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: both pointers receive a new handle, which is owned at once.
    let (mut read, write) = unsafe {
        assert_ne!(CreatePipe(&mut read, &mut write, std::ptr::null(), 0), 0);
        (
            File::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    };
    let handle = write.as_raw_handle();
    // SAFETY: the handle is open.
    let marked = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    assert_ne!(marked, 0);
    let folder = Folder::shared();
    let child = start(&folder, &["write-handle", &(handle as usize).to_string()]);
    // The number means nothing there: the write fails, or the strict handle checks end the
    // program with the status of an invalid handle.
    let code = child.wait(LIMIT);
    assert!(matches!(code, Some(0 | 0xC000_0008)), "{code:?}");
    drop(write);
    let mut arrived = Vec::new();
    read.read_to_end(&mut arrived).unwrap();
    assert!(arrived.is_empty(), "{arrived:?}");
}

#[test]
fn dropping_the_owner_kills_the_program() {
    let folder = Folder::shared();
    let mut child = start(&folder, &["wait"]);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    assert_eq!(child.wait(Duration::from_millis(100)), None);
    let begun = std::time::Instant::now();
    drop(child);
    // The end of the output says that the program is gone.
    line.clear();
    assert_eq!(output.read_line(&mut line).unwrap(), 0);
    assert!(begun.elapsed() < LIMIT);
}

#[test]
fn a_program_that_is_not_there_is_an_error() {
    let folder = Folder::shared();
    assert!(sandbox::start(&folder.0.join("missing.exe"), &[]).is_err());
}

#[test]
fn a_program_that_is_not_named_in_full_is_not_started() {
    assert!(sandbox::start("sandbox_probe.exe".as_ref(), &[]).is_err());
}
