//! Every scenario in `scenarios/` must give the outcome written next to it.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

use tripwarden_core::read_events;
use tripwarden_replay::{Expected, check, replay};
use tripwarden_rules::{Config, RulesEngine};

#[test]
fn every_scenario_gives_the_expected_outcome() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scenarios");
    let mut failures = Vec::new();
    let mut count = 0;
    for folder in fs::read_dir(root).unwrap() {
        let folder = folder.unwrap().path();
        let expected: Expected =
            serde_json::from_str(&fs::read_to_string(folder.join("expected.json")).unwrap())
                .unwrap();
        let events = read_events(BufReader::new(
            File::open(folder.join("events.jsonl")).unwrap(),
        ))
        .unwrap();
        let mut engine = RulesEngine::new(Config::default());
        let findings = replay(&mut engine, events).unwrap();
        if let Err(mismatch) = check(&findings, &expected) {
            failures.push(format!("{}: {mismatch}", folder.display()));
        }
        count += 1;
    }
    assert!(count > 0 && failures.is_empty(), "{}", failures.join("\n"));
}
