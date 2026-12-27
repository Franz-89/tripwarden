#![cfg(windows)]

use std::collections::HashSet;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tripwarden_win::{ProcessTrace, RawEvent, RawProcess};

#[test]
#[ignore = "needs administrator rights"]
fn sees_short_lived_process() {
    let session = format!("tripwarden-test-short-{}", std::process::id());
    let started: Arc<Mutex<Vec<RawProcess>>> = Arc::new(Mutex::new(Vec::new()));
    let started_cb = Arc::clone(&started);

    let trace = ProcessTrace::start(&session, move |event| {
        if let RawEvent::Started(proc_info) = event
            && let Ok(mut guard) = started_cb.lock()
        {
            guard.push(proc_info);
        }
    })
    .expect("start ProcessTrace as administrator");

    // Give the real-time consumer a brief moment to settle before spawning.
    std::thread::sleep(Duration::from_millis(200));

    let my_pid = std::process::id();
    let mut spawned_pids = HashSet::with_capacity(50);
    for n in 1..=50u32 {
        let mut child = Command::new("cmd")
            .args(["/c", "exit", &n.to_string()])
            .spawn()
            .expect("spawn cmd.exe");
        spawned_pids.insert(child.id());
        let status = child.wait().expect("wait for cmd.exe");
        assert_eq!(status.code(), Some(n as i32));
    }

    // Wait briefly until ETW flushes, or up to a short timeout before stopping.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let seen = started
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|p| p.parent_pid == Some(my_pid) && spawned_pids.contains(&p.pid))
                    .count()
            })
            .unwrap_or(0);
        if seen >= 50 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let stats = trace.stop().expect("stop ProcessTrace");
    assert_eq!(stats.lost, 0, "expected 0 lost ETW events");
    assert_eq!(stats.undecoded, 0, "expected every process event decoded");

    let recorded = started.lock().expect("lock recorded events");
    let matching: Vec<&RawProcess> = recorded
        .iter()
        .filter(|p| p.parent_pid == Some(my_pid) && spawned_pids.contains(&p.pid))
        .collect();

    assert_eq!(
        matching.len(),
        50,
        "expected 50 Started events for spawned cmd.exe processes, got {}",
        matching.len()
    );

    let with_cmd_line = matching
        .iter()
        .filter(|p| {
            p.command_line
                .as_deref()
                .is_some_and(|cmd| cmd.to_ascii_lowercase().contains("exit"))
        })
        .count();

    assert!(
        with_cmd_line >= 49,
        "expected command line in at least 49 of 50 processes, got {with_cmd_line}"
    );

    let with_image = matching
        .iter()
        .filter(|p| {
            p.image
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().ends_with(r"\cmd.exe"))
        })
        .count();
    assert!(
        with_image >= 49,
        "expected the image path in at least 49 of 50 processes, got {with_image}"
    );
}

#[test]
#[ignore = "needs administrator rights"]
fn failing_to_start_the_second_session_stops_the_first() {
    // The longest name ferrisetw accepts is 200 characters: the derived one does not fit.
    let session = format!(
        "{:x<196}",
        format!("tripwarden-test-{}-", std::process::id())
    );

    assert!(ProcessTrace::start(&session, |_| {}).is_err());

    let running = ferrisetw::trace::query_running_trace_names().expect("list sessions");
    assert!(
        !running.iter().any(|name| name.to_string_lossy() == session),
        "the first session was left running"
    );
}

#[test]
#[ignore = "needs administrator rights"]
fn restarts_after_a_leaked_session() {
    let session = format!("tripwarden-test-leaked-{}", std::process::id());

    let first = ProcessTrace::start(&session, |_| {}).expect("start first ProcessTrace");
    // Simulate a crashed recorder that left its ETW session running without calling stop().
    std::mem::forget(first);

    let second = ProcessTrace::start(&session, |_| {})
        .expect("second ProcessTrace should clean up leaked session and start");
    let stats = second.stop().expect("stop second ProcessTrace");
    assert_eq!(stats.lost, 0);
}
