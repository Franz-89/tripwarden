//! `tripwarden evaluate`: what the rules make of a recording of this PC. Nothing is sent or
//! changed; it exists to find false alarms before the service is installed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::Path;

use tripwarden_core::{Finding, Level, RuleId, Timestamp, read_events};
use tripwarden_explain::{Context, Language, explain};
use tripwarden_replay::replay;
use tripwarden_rules::{Config, RulesEngine, SystemFolders};

/// Evaluates the recording at `path` and writes a report. `details` adds the raw clues, which
/// hold paths and names of this PC.
pub fn evaluate(path: &Path, details: bool, out: &mut impl Write) -> Result<(), String> {
    let file = File::open(path).map_err(|error| format!("cannot open the recording: {error}"))?;
    let events = read_events(BufReader::new(file)).map_err(|error| error.to_string())?;
    let mut engine = RulesEngine::new(Config {
        folders: folders(|name| std::env::var(name).ok()),
        ..Config::default()
    });
    let mut findings = replay(&mut engine, events).map_err(|error| error.to_string())?;
    let replaced: Vec<u64> = findings
        .iter()
        .flat_map(|finding| finding.supersedes.iter().copied())
        .collect();
    findings.retain(|finding| !replaced.contains(&finding.id));
    report(&findings, details, out).map_err(|error| format!("cannot write the report: {error}"))
}

fn report(findings: &[Finding], details: bool, out: &mut impl Write) -> io::Result<()> {
    for level in [Level::High, Level::Review, Level::Info] {
        let of_level = findings.iter().filter(|finding| finding.level == level);
        writeln!(out, "{level:?}: {}", of_level.clone().count())?;
        // Findings by the set of rules that made them.
        let mut kinds: BTreeMap<Vec<RuleId>, usize> = BTreeMap::new();
        for finding in of_level {
            let mut rules: Vec<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
            rules.sort_unstable();
            rules.dedup();
            *kinds.entry(rules).or_default() += 1;
        }
        for (rules, count) in kinds {
            writeln!(out, "  {count} x {rules:?}")?;
        }
    }
    for finding in findings.iter().filter(|f| f.level != Level::Info) {
        let context = Context {
            user_name: std::env::var("USERNAME").unwrap_or_default(),
            computer_name: std::env::var("COMPUTERNAME").unwrap_or_default(),
            now: finding
                .clues
                .iter()
                .map(|clue| clue.at)
                .max()
                .unwrap_or(Timestamp(0)),
            utc_offset_minutes: 0,
            language: Language::English,
        };
        let text = explain(finding, &context);
        writeln!(out, "\n#{} {:?}: {}", finding.id, finding.level, text.title)?;
        writeln!(out, "{}", text.summary)?;
        for action in &text.actions {
            writeln!(out, "  proposed: {}", action.text)?;
        }
        if details {
            for clue in &finding.clues {
                writeln!(
                    out,
                    "  {:?} {:?} {:?} {:?}",
                    clue.weight, clue.rule, clue.subject, clue.detail
                )?;
            }
        }
    }
    Ok(())
}

/// The system folders of this PC, taken from the environment.
pub(crate) fn folders(variable: impl Fn(&str) -> Option<String>) -> SystemFolders {
    let usual = SystemFolders::default();
    let mut program_files: Vec<String> = ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(&variable)
        .collect();
    program_files.dedup();
    if program_files.is_empty() {
        program_files = usual.program_files;
    }
    // The public profile lies beside those of the users.
    let users = variable("PUBLIC")
        .and_then(|public| Some(public.rsplit_once('\\')?.0.to_owned()))
        .unwrap_or(usual.users);
    SystemFolders {
        windows: variable("SystemRoot").unwrap_or(usual.windows),
        program_files,
        users,
        program_data: variable("ProgramData").unwrap_or(usual.program_data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_come_from_the_environment() {
        let found = folders(|name| {
            let value = match name {
                "SystemRoot" => r"D:\Windows",
                "ProgramW6432" | "ProgramFiles" => r"D:\Program Files",
                "PUBLIC" => r"D:\Users\Public",
                _ => return None,
            };
            Some(value.to_owned())
        });
        assert_eq!(found.windows, r"D:\Windows");
        assert_eq!(found.program_files, [r"D:\Program Files"]);
        assert_eq!(found.users, r"D:\Users");
        assert_eq!(found.program_data, r"C:\ProgramData");
        assert_eq!(folders(|_| None), SystemFolders::default());
    }

    #[test]
    fn a_scenario_is_reported() {
        let scenarios = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scenarios");
        let mut recordings: Vec<_> = walk(&scenarios);
        recordings.sort();
        assert!(!recordings.is_empty());
        for recording in recordings {
            let mut out = Vec::new();
            evaluate(&recording, true, &mut out).unwrap();
            assert!(String::from_utf8(out).unwrap().starts_with("High: "));
        }
    }

    fn walk(folder: &Path) -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(walk(&path));
            } else if path.extension().is_some_and(|e| e == "jsonl") {
                found.push(path);
            }
        }
        found
    }
}
