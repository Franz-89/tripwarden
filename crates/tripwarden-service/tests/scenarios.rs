//! Every scenario of the rules, through the core and a real store.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

use tripwarden_core::{Event, Finding, Level, Timestamp, read_events};
use tripwarden_replay::{Expected, check, replay};
use tripwarden_rules::{Config, RulesEngine, SystemFolders};
use tripwarden_service::{Core, CoreConfig, Output};
use tripwarden_store::{State, Store};

struct Scenario {
    name: String,
    events: Vec<Event>,
    expected: Expected,
}

fn scenarios() -> Vec<Scenario> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scenarios");
    let scenarios: Vec<Scenario> = fs::read_dir(root)
        .unwrap()
        .map(|folder| {
            let folder = folder.unwrap().path();
            let expected = fs::read_to_string(folder.join("expected.json")).unwrap();
            let events = File::open(folder.join("events.jsonl")).unwrap();
            Scenario {
                name: folder.display().to_string(),
                events: read_events(BufReader::new(events))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                expected: serde_json::from_str(&expected).unwrap(),
            }
        })
        .collect();
    assert!(!scenarios.is_empty());
    scenarios
}

fn open(dir: &Path, now: Timestamp) -> Core {
    let config = CoreConfig {
        dir: dir.to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    Core::open(config, now).unwrap().0
}

fn observe(core: &mut Core, events: &[Event]) -> Vec<Output> {
    let mut outputs = Vec::new();
    for event in events {
        outputs.extend(core.observe(event, event.at));
        outputs.extend(core.tick(event.at));
    }
    outputs
}

/// The open findings in the store, by id.
fn open_findings(dir: &Path, now: Timestamp) -> Vec<Finding> {
    let (store, problems) = Store::open(dir, now).unwrap();
    assert_eq!(problems, []);
    let mut findings: Vec<Finding> = store
        .findings(None, usize::MAX)
        .into_iter()
        .filter(|entry| entry.state == State::Open)
        .map(|entry| store.finding(entry.id).unwrap().unwrap().finding)
        .collect();
    findings.sort_by_key(|finding| finding.id);
    findings
}

fn highest_told(outputs: &[Output]) -> Option<Level> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Notify { level, .. } => Some(*level),
            _ => None,
        })
        .max()
}

#[test]
fn the_core_saves_and_tells_what_the_rules_find() {
    for scenario in scenarios() {
        let mut engine = RulesEngine::new(Config::default());
        let events = scenario.events.iter().cloned().map(Ok);
        let mut alone = replay(&mut engine, events).unwrap();
        let replaced: BTreeSet<u64> = alone
            .iter()
            .flat_map(|finding| finding.supersedes.iter().copied())
            .collect();
        alone.retain(|finding| !replaced.contains(&finding.id));
        alone.sort_by_key(|finding| finding.id);

        let dir = tempfile::tempdir().unwrap();
        let end = scenario.events.last().unwrap().at;
        let mut core = open(dir.path(), scenario.events[0].at);
        let outputs = observe(&mut core, &scenario.events);
        assert!(core.close(end), "{}", scenario.name);
        let saved = open_findings(dir.path(), end);
        assert_eq!(saved, alone, "{}", scenario.name);
        check(&saved, &scenario.expected).unwrap();
        let worth_telling = scenario
            .expected
            .max_level
            .filter(|level| *level > Level::Info);
        assert_eq!(highest_told(&outputs), worth_telling, "{}", scenario.name);
    }
}

/// The service stops without warning after any event, starts again and is told everything from
/// the beginning, as the collector does with what still exists.
#[test]
fn an_interruption_after_any_event_changes_nothing_in_the_end() {
    for scenario in scenarios() {
        // An hour later: longer than any wait, shorter than the life of a finding.
        let end = scenario.events.last().unwrap().at;
        for stop in 0..=scenario.events.len() {
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), scenario.events[0].at);
            let mut before = observe(&mut core, &scenario.events[..stop]);
            if stop == scenario.events.len() {
                // What waits for its turn is told within a minute; cut off before that, it would
                // rightly be told after the restart.
                before.extend(core.tick(Timestamp(end.0 + 60_000)));
            }
            drop(core);
            let left = open_findings(dir.path(), end);

            let mut core = open(dir.path(), scenario.events[0].at);
            let after = observe(&mut core, &scenario.events);
            assert!(core.close(end), "{} {stop}", scenario.name);
            let saved = open_findings(dir.path(), end);
            check(&saved, &scenario.expected)
                .unwrap_or_else(|mismatch| panic!("{} {stop}: {mismatch}", scenario.name));
            // What was told before the interruption is not told again.
            let told = highest_told(&before);
            if stop == scenario.events.len() {
                assert_eq!(highest_told(&after), None, "{} {stop}", scenario.name);
            } else {
                assert_eq!(
                    told.max(highest_told(&after)),
                    scenario
                        .expected
                        .max_level
                        .filter(|level| *level > Level::Info),
                    "{} {stop}",
                    scenario.name
                );
            }
            // No id is used twice: a finding that was left is still about the same thing.
            for old in &left {
                if let Some(same) = saved.iter().find(|finding| finding.id == old.id) {
                    assert_eq!(same, old, "{} {stop}", scenario.name);
                }
            }
        }
    }
}
