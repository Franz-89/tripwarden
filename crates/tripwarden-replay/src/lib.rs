//! Portable event replay and scenario expectation checking for Tripwarden.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};
use tripwarden_core::{Engine, Event, Finding, Level, LogError, RuleId};

/// Expected outcome of replaying a scenario; `max_level: None` means no finding at all,
/// and `note: None` means no explanation was provided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    #[serde(default)]
    pub max_level: Option<Level>,
    pub rules: Vec<RuleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Difference between replayed findings and an [`Expected`] specification (`None` = no findings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub expected_max_level: Option<Level>,
    pub actual_max_level: Option<Level>,
    pub missing_rules: Vec<RuleId>,
    pub unexpected_rules: Vec<RuleId>,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected max_level {:?} (got {:?}), missing: {:?}, unexpected: {:?}",
            self.expected_max_level,
            self.actual_max_level,
            self.missing_rules,
            self.unexpected_rules
        )
    }
}

impl std::error::Error for Mismatch {}

/// Feeds every event into `engine`, keeping the latest version of each finding by `id`.
pub fn replay(
    engine: &mut dyn Engine,
    events: impl Iterator<Item = Result<Event, LogError>>,
) -> Result<Vec<Finding>, LogError> {
    let mut findings = Vec::new();
    let mut positions = HashMap::new();

    for event in events {
        for finding in engine.observe(&event?) {
            if let Some(&idx) = positions.get(&finding.id) {
                findings[idx] = finding;
            } else {
                positions.insert(finding.id, findings.len());
                findings.push(finding);
            }
        }
    }
    Ok(findings)
}

/// Checks `findings` against `expected`, returning missing and unexpected rules on mismatch.
pub fn check(findings: &[Finding], expected: &Expected) -> Result<(), Mismatch> {
    let actual_max_level = findings.iter().map(|f| f.level).max();
    let want: BTreeSet<RuleId> = expected.rules.iter().copied().collect();
    let actual: BTreeSet<RuleId> = findings
        .iter()
        .flat_map(|f| &f.clues)
        .map(|c| c.rule)
        .collect();
    let missing_rules: Vec<RuleId> = want.difference(&actual).copied().collect();
    let unexpected_rules: Vec<RuleId> = actual.difference(&want).copied().collect();

    if actual_max_level == expected.max_level
        && missing_rules.is_empty()
        && unexpected_rules.is_empty()
    {
        Ok(())
    } else {
        Err(Mismatch {
            expected_max_level: expected.max_level,
            actual_max_level,
            missing_rules,
            unexpected_rules,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::BufReader;
    use std::path::Path;

    use tripwarden_core::{Clue, EventKind, Subject, Timestamp, Weight, read_events};

    use super::*;

    fn finding(id: u64, level: Level, rules: &[RuleId]) -> Finding {
        Finding {
            id,
            level,
            clues: rules
                .iter()
                .map(|&rule| Clue {
                    rule,
                    weight: Weight::Medium,
                    at: Timestamp(1_700_000_000_000),
                    subject: Subject::Defender,
                    detail: None,
                    change: None,
                })
                .collect(),
            programs: Vec::new(),
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        }
    }

    #[test]
    fn check_reports_missing_and_unexpected_rules_and_level() {
        let findings = [finding(
            1,
            Level::High,
            &[RuleId::DefenderWeakened, RuleId::AutostartUnsigned],
        )];
        let ok = Expected {
            max_level: Some(Level::High),
            rules: vec![RuleId::AutostartUnsigned, RuleId::DefenderWeakened],
            note: None,
        };
        assert_eq!(check(&findings, &ok), Ok(()));

        let err = check(
            &findings,
            &Expected {
                max_level: Some(Level::Review),
                rules: vec![RuleId::DefenderWeakened, RuleId::KnownMalware],
                note: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.expected_max_level, Some(Level::Review));
        assert_eq!(err.actual_max_level, Some(Level::High));
        assert_eq!(err.missing_rules, vec![RuleId::KnownMalware]);
        assert_eq!(err.unexpected_rules, vec![RuleId::AutostartUnsigned]);

        let none = Expected {
            max_level: None,
            rules: Vec::new(),
            note: None,
        };
        assert_eq!(check(&[], &none), Ok(()));
        assert!(check(&findings, &none).is_err());
    }

    #[test]
    fn a_misspelled_expectation_is_rejected() {
        let json = r#"{"max_levl":"high","rules":[]}"#;
        assert!(serde_json::from_str::<Expected>(json).is_err());
    }

    #[test]
    fn replay_updates_existing_finding_by_id() {
        struct Updating(usize);
        impl Engine for Updating {
            fn observe(&mut self, _: &Event) -> Vec<Finding> {
                self.0 += 1;
                if self.0 == 1 {
                    vec![finding(1, Level::Info, &[RuleId::UnsignedUnusualFolder])]
                } else {
                    vec![finding(
                        1,
                        Level::High,
                        &[RuleId::UnsignedUnusualFolder, RuleId::DefenderWeakened],
                    )]
                }
            }
        }
        let events = [0, 1].map(|i| {
            Ok(Event {
                at: Timestamp(1_700_000_000_000 + i),
                kind: EventKind::EventsLost { count: i as u64 },
            })
        });
        let out = replay(&mut Updating(0), events.into_iter()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].level, Level::High);
        assert_eq!(out[0].clues.len(), 2);
    }

    fn has_disallowed_user_path(raw: &str) -> bool {
        let lower = raw
            .replace("\\\\", "\\")
            .replace('/', "\\")
            .to_ascii_lowercase();
        let needle = r"c:\users\";
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(needle) {
            let after = &rest[pos + needle.len()..];
            let seg: String = after
                .chars()
                .take_while(|c| !matches!(c, '\\' | '"' | '\'' | ' ' | '\r' | '\n' | ',' | '}'))
                .collect();
            if !seg.is_empty() && seg != "user" {
                return true;
            }
            rest = after;
        }
        false
    }

    #[test]
    fn every_scenario_is_readable() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("scenarios");
        let mut folders: Vec<_> = fs::read_dir(&root)
            .expect("read scenarios dir")
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir())
            .collect();
        folders.sort();
        assert!(!folders.is_empty());

        for folder in folders {
            let name = folder.file_name().unwrap().to_string_lossy();
            let (ev_path, exp_path) = (folder.join("events.jsonl"), folder.join("expected.json"));
            assert!(
                ev_path.is_file() && exp_path.is_file(),
                "{name}: missing files"
            );

            let exp_text = fs::read_to_string(&exp_path).unwrap();
            let ev_text = fs::read_to_string(&ev_path).unwrap();
            assert!(
                !has_disallowed_user_path(&exp_text) && !has_disallowed_user_path(&ev_text),
                "{name}: disallowed C:\\Users\\ path"
            );
            let _: Expected =
                serde_json::from_str(&exp_text).unwrap_or_else(|e| panic!("{name}: {e}"));

            let mut prev = None;
            let mut count = 0usize;
            for item in read_events(BufReader::new(File::open(&ev_path).unwrap()))
                .unwrap_or_else(|e| panic!("{name}: {e}"))
            {
                let ev = item.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(
                    prev.is_none_or(|p| ev.at >= p),
                    "{name}: timestamps out of order"
                );
                prev = Some(ev.at);
                count += 1;
            }
            assert!(count > 0, "{name}: empty scenario");
        }
    }
}
