//! The Defender of this PC on a harmless file and on the EICAR test file, which is put together
//! here and never stored.

#![cfg(windows)]

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_core::event::WinPath;
use tripwarden_win::defender_scan::{DefenderScan, scan_file};

/// A temporary folder, removed at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tripwarden-defender-{name} (test)-{}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // Defender may hold a file it has found for a moment.
        for _ in 0..250 {
            if fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn scan(file: &std::path::Path) -> DefenderScan {
    let begun = Instant::now();
    let result = scan_file(&WinPath::new(file.to_str().unwrap()));
    println!("{result:?} in {:?}", begun.elapsed());
    result
}

#[test]
#[ignore = "asks the Defender of this PC"]
fn a_harmless_file_is_clean() {
    let folder = Folder::new("clean");
    let file = folder.0.join("a harmless file.txt");
    fs::write(&file, b"nothing to see").unwrap();
    assert_eq!(scan(&file), DefenderScan::Clean);
    assert_eq!(fs::read(&file).unwrap(), b"nothing to see");
}

#[test]
fn a_file_that_is_not_there_is_unknown() {
    let folder = Folder::new("missing");
    assert!(matches!(
        scan(&folder.0.join("missing.exe")),
        DefenderScan::Unknown { .. }
    ));
}

#[test]
#[ignore = "raises a detection in the Defender of this PC"]
fn the_eicar_test_file_is_a_threat() {
    let folder = Folder::new("eicar");
    let file = folder.0.join("eicar.com");
    let content = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    if let Err(error) = fs::write(&file, content) {
        println!("Defender refused the file before it was written: {error}");
        return;
    }
    let result = scan(&file);
    let opened = fs::File::open(&file).map(drop);
    println!("afterwards: {opened:?}");
    match result {
        DefenderScan::Threat { name } => assert!(name.contains("EICAR"), "{name}"),
        // The real-time protection may have removed the file first: then there is nothing to ask
        // about, and the answer must not be "clean".
        DefenderScan::Unknown { .. } => assert!(opened.is_err(), "the file is still readable"),
        DefenderScan::Clean => panic!("EICAR reported clean"),
    }
}
