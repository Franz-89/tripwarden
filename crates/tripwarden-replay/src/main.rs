//! Command-line event log replayer for Tripwarden.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;

use tripwarden_core::{Engine, Event, EventKind, Finding, read_events};
use tripwarden_replay::replay;

const USAGE: &str = "usage: tripwarden-replay <events.jsonl>";

#[derive(Default)]
struct SummaryEngine {
    total: u64,
    by_kind: BTreeMap<&'static str, u64>,
}

impl Engine for SummaryEngine {
    fn observe(&mut self, event: &Event) -> Vec<Finding> {
        let label = match &event.kind {
            EventKind::ProcessStarted { .. } => "process_started",
            EventKind::ProcessEnded { .. } => "process_ended",
            EventKind::ScriptBlock { .. } => "script_block",
            EventKind::DefenderDetection { .. } => "defender_detection",
            EventKind::DefenderState { .. } => "defender_state",
            EventKind::DefenderExclusion { .. } => "defender_exclusion",
            EventKind::Autostart { .. } => "autostart",
            EventKind::BrowserExtension { .. } => "browser_extension",
            EventKind::Proxy { .. } => "proxy",
            EventKind::Hosts { .. } => "hosts",
            EventKind::HostsUnread { .. } => "hosts_unread",
            EventKind::FolderUnread { .. } => "folder_unread",
            EventKind::Shortcut { .. } => "shortcut",
            EventKind::FileFacts { .. } => "file_facts",
            EventKind::FileAnalysis { .. } => "file_analysis",
            EventKind::EventsLost { .. } => "events_lost",
        };
        self.total += 1;
        *self.by_kind.entry(label).or_insert(0) += 1;
        Vec::new()
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.len() != 1 {
        eprintln!("{USAGE}");
        return ExitCode::from(1);
    }

    let file = match File::open(&args[0]) {
        Ok(file) => file,
        Err(err) => {
            eprintln!("error: failed to open '{}': {err}", args[0].display());
            return ExitCode::from(1);
        }
    };
    let events = match read_events(BufReader::new(file)) {
        Ok(events) => events,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    let mut engine = SummaryEngine::default();
    let findings = match replay(&mut engine, events) {
        Ok(findings) => findings,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    println!("events: {}", engine.total);
    for (kind, count) in &engine.by_kind {
        println!("  {kind}: {count}");
    }
    println!("findings: {}", findings.len());
    ExitCode::SUCCESS
}
