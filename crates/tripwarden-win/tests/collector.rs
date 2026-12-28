//! The whole collector on the real system. Only counts are printed.

#![cfg(windows)]

use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_core::{AutostartEntry, AutostartKind, Change, Event, EventKind, ExclusionKind};
use tripwarden_win::{Baseline, Collector, CollectorOptions};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

fn threads() -> usize {
    // SAFETY: a snapshot of the threads; the handle is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    assert_ne!(snapshot, INVALID_HANDLE_VALUE);
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut count = 0;
    // SAFETY: `entry.dwSize` is set and the snapshot is open.
    let mut more = unsafe { Thread32First(snapshot, &mut entry) };
    while more != 0 {
        count += usize::from(entry.th32OwnerProcessID == std::process::id());
        // SAFETY: as above.
        more = unsafe { Thread32Next(snapshot, &mut entry) };
    }
    // SAFETY: closes the handle opened above.
    unsafe { CloseHandle(snapshot) };
    count
}

fn handles() -> u32 {
    let mut count = 0;
    // SAFETY: the pseudo handle of this process and a valid output.
    unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    count
}

/// Runs a collector for `seconds` and returns what it sent, its states and the time to stop.
fn collect(previous: Option<Baseline>, seconds: u64) -> (Vec<Event>, Vec<String>, Duration, u64) {
    let (sender, receiver): (_, Receiver<Event>) = mpsc::sync_channel(4096);
    let reader = thread::spawn(move || receiver.iter().collect::<Vec<_>>());
    let options = CollectorOptions {
        session: "TripwardenCollectorTest".to_owned(),
        facts: false,
        previous,
        data: None,
    };
    let collector = Collector::start(options, sender).expect("start the collector");
    thread::sleep(Duration::from_secs(seconds));
    let states = collector
        .status()
        .into_iter()
        .map(|s| format!("{}: {}", s.name, s.error.as_deref().unwrap_or("ok")))
        .collect();
    let stopping = Instant::now();
    let stats = collector.stop().expect("stop the collector");
    let took = stopping.elapsed();
    let events = reader.join().expect("join the reader");
    (events, states, took, stats.lost)
}

fn autostarts(events: &[Event], wanted: Change) -> Vec<&AutostartEntry> {
    events
        .iter()
        .filter_map(|event| match &event.kind {
            EventKind::Autostart {
                change,
                entry,
                suspects,
            } if *change == wanted => {
                // Nothing was seen happening: nobody is suspected.
                assert!(suspects.is_empty());
                Some(entry)
            }
            _ => None,
        })
        .collect()
}

#[test]
#[ignore = "needs administrator rights"]
fn reports_what_exists_and_what_changed_since_and_stops_clean() {
    let invented = AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
        name: "TripwardenInvented".to_owned(),
        command: "invented.exe".to_owned(),
        target: None,
    };
    let (first, states, took, lost) = collect(None, 12);
    let present: Vec<AutostartEntry> = autostarts(&first, Change::Present)
        .into_iter()
        .cloned()
        .collect();
    for state in &states {
        println!("{state}");
    }
    println!(
        "present: {}, events: {}, lost: {lost}, stop: {took:?}",
        present.len(),
        first.len()
    );
    assert!(!present.is_empty());
    assert!(took < Duration::from_secs(10));
    assert_eq!(autostarts(&first, Change::Added).len(), 0);
    assert_eq!(autostarts(&first, Change::Removed).len(), 0);
    assert!(
        first
            .iter()
            .any(|e| matches!(e.kind, EventKind::FileFacts { .. }))
    );

    // One entry is forgotten and one is invented, as is an exclusion.
    let mut previous = Baseline {
        entries: present.clone(),
        exclusions: vec![(ExclusionKind::Extension, "tripwarden-invented".to_owned())],
    };
    previous.entries.pop();
    previous.entries.push(invented.clone());

    // Threads and handles that Windows keeps for the process are there after the first run.
    thread::sleep(Duration::from_secs(5));
    let before = (threads(), handles());
    let (second, _, took, _) = collect(Some(previous), 12);
    thread::sleep(Duration::from_secs(5));
    let after = (threads(), handles());
    println!("threads and handles before: {before:?}, after: {after:?}, stop: {took:?}");

    assert!(took < Duration::from_secs(10));
    assert!(autostarts(&second, Change::Removed).contains(&&invented));
    assert!(!autostarts(&second, Change::Added).is_empty());
    assert!(second.iter().any(|e| matches!(
        &e.kind,
        EventKind::DefenderExclusion {
            change: Change::Removed,
            ..
        }
    )));
}
