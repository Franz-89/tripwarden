//! Every scenario of the rules, through the core and a real store.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

use tripwarden_actions::{Failure, System};
use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Change, Event, EventKind,
    ExclusionKind, FileAnalysis, FileFacts, Finding, KnownMalware, Level, MalwareSource,
    ProcessKey, ProxyKind, ProxySetting, Sha256, Signature, Subject, Timestamp, Unexamined,
    WinPath, read_events,
};
use tripwarden_protocol::{Caller, Outcome, Request, Response, Setting, State as Shown};
use tripwarden_replay::{Expected, check, replay};
use tripwarden_rules::{Config, RulesEngine, SystemFolders};
use tripwarden_service::{Core, CoreConfig, Output, Reply};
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

const START: i64 = 1_800_000_000_000;
const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// A copy of PowerShell that nobody signed.
const COPY: &str = r"C:\Users\user\AppData\Local\Temp\x\powershell.exe";

/// The value of the registry as it is on the PC: only the same value can be removed.
struct Registry(Vec<AutostartEntry>);

impl System for Registry {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
        Ok(None)
    }

    fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
        Ok(())
    }

    fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), Failure> {
        Ok(())
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        let there = self.0.iter().position(|value| value.name == entry.name);
        let there = there.ok_or(Failure::AlreadyGone)?;
        if self.0[there] != *entry {
            return Err(Failure::Changed);
        }
        self.0.remove(there);
        Ok(())
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        Ok(())
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
        Ok(())
    }
}

/// A core that may run actions, with the time of its events.
struct Pc {
    core: Core,
    at: i64,
    told: Vec<u64>,
    _dir: tempfile::TempDir,
}

impl Pc {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut pc = Self {
            core: open(dir.path(), Timestamp(START)),
            at: START,
            told: Vec::new(),
            _dir: dir,
        };
        pc.ask(&Request::ChangeSetting(Setting::ObserveOnly(false)));
        pc
    }

    fn see(&mut self, kind: EventKind) {
        self.at += 100;
        let at = Timestamp(self.at);
        for output in observe(&mut self.core, &[Event { at, kind }]) {
            if let Output::Notify { finding, .. } = output {
                self.told.push(finding);
            }
        }
    }

    /// Nothing happens for this long. Two events: a pause is believed when the second confirms
    /// it.
    fn rest(&mut self, time: i64) {
        self.at += time;
        for pid in [40, 44] {
            self.start(pid, r"C:\Program Files\App\app.exe");
        }
    }

    fn start(&mut self, pid: u32, image: &str) {
        let started = Timestamp(self.at);
        self.see(EventKind::ProcessStarted {
            process: ProcessKey { pid, started },
            parent: None,
            image: Some(WinPath::new(image)),
            command_line: None,
        });
    }

    fn ask(&mut self, request: &Request) -> (Reply, Vec<Output>) {
        let now = Timestamp(self.at);
        self.core.handle(request, Caller::Administrator, now)
    }

    /// All the findings with their state, by number.
    fn findings(&mut self) -> BTreeMap<u64, (Shown, u64, Finding)> {
        let mut findings = BTreeMap::new();
        // Some numbers are of findings that joined another before anybody saw them.
        for id in 1..1_500 {
            if let (Reply::Now(Response::Finding(view)), _) = self.ask(&Request::Finding { id }) {
                findings.insert(id, (view.state, view.revision, view.finding));
            }
        }
        findings
    }

    /// The open findings that offer to remove the value.
    fn offering(&mut self) -> Vec<u64> {
        let offers = |finding: &Finding| finding.actions.iter().any(removes_the_value);
        self.findings()
            .into_iter()
            .filter(|(_, (state, _, finding))| *state == Shown::Open && offers(finding))
            .map(|(id, _)| id)
            .collect()
    }

    fn state(&mut self, id: u64) -> Shown {
        self.findings()[&id].0
    }

    fn newest(&mut self) -> u64 {
        *self.findings().last_key_value().unwrap().0
    }

    /// Asks a finding to remove the value, and does it.
    fn remove_the_value(&mut self, finding: u64, registry: &mut Registry) -> Vec<Outcome> {
        let content = self.findings().remove(&finding).unwrap().2;
        let action = content.actions.iter().position(removes_the_value).unwrap();
        self.run(finding, action, registry)
    }

    /// Asks a finding for one of its actions, and does it.
    fn run(&mut self, finding: u64, action: usize, system: &mut impl System) -> Vec<Outcome> {
        let revision = self.findings().remove(&finding).unwrap().1;
        let (reply, mut outputs) = self.ask(&Request::RunActions {
            finding,
            revision,
            actions: vec![u32::try_from(action).unwrap()],
        });
        assert!(matches!(reply, Reply::Later(_)), "{reply:?}");
        loop {
            let mut job = None;
            for output in outputs {
                match output {
                    Output::Job(next) => job = Some(next),
                    Output::Answer {
                        response: Response::Ran(run),
                        ..
                    } => return run.steps.iter().filter_map(|step| step.outcome).collect(),
                    _ => {}
                }
            }
            let result = job.expect("a job or the answer").run(system);
            outputs = self.core.job_done(result, Timestamp(self.at));
        }
    }
}

fn removes_the_value(action: &Action) -> bool {
    matches!(action, Action::RemoveAutostart(entry) if entry.name == "Updater")
}

/// A value that starts an encoded PowerShell, longer than what is kept of it when memory is
/// short.
fn encoded_value() -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        name: "Updater".into(),
        command: format!("{COPY} -w hidden -enc {}", "aQBlAHgA".repeat(100)),
        target: Some(WinPath::new(COPY)),
    }
}

fn listed(change: Change, entry: AutostartEntry) -> EventKind {
    EventKind::Autostart {
        change,
        entry,
        suspects: Vec::new(),
    }
}

/// Decoys that hide a PowerShell too, more of them than the table holds with their whole
/// commands.
fn flood(pc: &mut Pc) {
    for index in 0..600 {
        let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        pc.see(listed(
            Change::Added,
            AutostartEntry {
                name: format!("decoy{index}"),
                command: format!("powershell -w hidden -c {}", "x".repeat(30_000)),
                target: Some(WinPath::new(shell)),
                ..encoded_value()
            },
        ));
    }
}

/// The value is found, by a finding with the number 1.
fn with_the_value_found() -> Pc {
    let mut pc = Pc::new();
    pc.see(EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(COPY),
            sha256: Some(Sha256([7; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    });
    pc.see(listed(Change::Added, encoded_value()));
    assert_eq!(pc.offering(), [1]);
    assert_eq!(pc.told, [1]);
    pc
}

#[test]
fn a_long_value_can_be_removed_after_its_program_runs_a_day_later() {
    let mut pc = with_the_value_found();
    pc.rest(DAY + MINUTE);
    pc.start(100, COPY);
    // One finding about it, with what can be done.
    let new = pc.newest();
    assert_ne!(new, 1);
    assert_eq!(pc.offering(), [new]);
    assert_eq!(pc.state(1), Shown::Superseded);
    let mut registry = Registry(vec![encoded_value()]);
    assert_eq!(pc.remove_the_value(new, &mut registry), [Outcome::Done]);
    assert!(registry.0.is_empty());
}

#[test]
fn a_long_value_can_be_removed_after_a_flood_too() {
    for listed_again in [false, true] {
        let mut pc = with_the_value_found();
        flood(&mut pc);
        pc.rest(DAY + MINUTE);
        pc.start(100, COPY);
        // The new finding knows only a part of the value: the first stays, with the action.
        let new = pc.newest();
        assert_eq!(pc.offering(), [1]);
        let (state, _, finding) = pc.findings().remove(&new).unwrap();
        assert_eq!(state, Shown::Open);
        assert!(finding.clues.iter().any(
            |clue| matches!(&clue.subject, Subject::Autostart(entry) if entry.name == "Updater")
        ));
        assert!(finding.supersedes.is_empty());
        let told = pc.told.clone();
        let mut from = 1;
        if listed_again {
            // From the whole value the new one can remove it, and takes the place of the first.
            pc.see(listed(Change::Present, encoded_value()));
            assert_eq!(pc.offering(), [new]);
            assert_eq!(pc.state(1), Shown::Superseded);
            assert_eq!(pc.told, told, "nothing new");
            from = new;
        }
        let mut registry = Registry(vec![encoded_value()]);
        assert_eq!(pc.remove_the_value(from, &mut registry), [Outcome::Done]);
        assert!(registry.0.is_empty());
    }
}

#[test]
fn a_value_dealt_with_is_not_offered_again_from_the_first_finding() {
    let mut pc = with_the_value_found();
    let revision = pc.findings()[&1].1;
    let dismiss = Request::Dismiss {
        finding: 1,
        revision,
    };
    assert_eq!(pc.ask(&dismiss).0, Reply::Now(Response::Done));
    flood(&mut pc);
    pc.rest(DAY + MINUTE);
    pc.start(100, COPY);
    // Its program ran, which the user has not seen yet; what they left there stays closed.
    let new = pc.newest();
    assert_eq!(pc.state(new), Shown::Open);
    assert!(pc.offering().is_empty());
    assert_eq!(pc.state(1), Shown::Dismissed);
}

/// The files that were moved away.
struct Folder(Vec<(String, Sha256)>);

impl System for Folder {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
        Ok(None)
    }

    fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
        Ok(())
    }

    fn quarantine(&mut self, path: &WinPath, content: &Sha256) -> Result<(), Failure> {
        self.0.push((path.text.clone(), *content));
        Ok(())
    }

    fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), Failure> {
        Ok(())
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        Ok(())
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
        Ok(())
    }
}

#[test]
fn malware_that_hides_its_content_is_really_put_in_quarantine() {
    let content = Sha256([7; 32]);
    for (real, runs) in [
        (None, false),
        (None, true),
        (Some(r"D:\Store\powershell.exe"), false),
        (Some(r"D:\Store\powershell.exe"), true),
    ] {
        let mut pc = Pc::new();
        let read = FileFacts {
            path: WinPath::new(COPY),
            real_path: real.map(|real| Box::new(WinPath::new(real))),
            sha256: Some(content),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        };
        pc.see(EventKind::FileFacts {
            facts: read.clone(),
        });
        pc.see(listed(Change::Added, encoded_value()));
        pc.see(EventKind::Proxy {
            change: Change::Present,
            proxy: ProxySetting {
                scope: Default::default(),
                kind: ProxyKind::Server,
                value: "127.0.0.1:8080".into(),
                local_program: Some(WinPath::new(COPY)),
            },
            suspects: Vec::new(),
        });
        pc.see(EventKind::FileAnalysis {
            analysis: FileAnalysis {
                path: WinPath::new(COPY),
                sha256: Some(content),
                outcome: AnalysisOutcome::Completed { yara: Vec::new() },
                known: Some(KnownMalware {
                    name: Some("Demo".into()),
                    source: MalwareSource::Defender,
                }),
            },
        });
        // Then a program holds it, and nobody can say any more what is in it nor where it is.
        pc.see(EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                sha256: None,
                signature: None,
                unexamined: Some(Unexamined::Held),
                ..read
            },
        });
        if runs {
            pc.start(100, COPY);
        }
        // A warning about a proxy stays for a minute by itself.
        pc.rest(2 * MINUTE);
        pc.core.tick(Timestamp(pc.at));
        let case = format!("{real:?} {runs}");
        let taken = real.unwrap_or(COPY);
        let is_quarantine = |action: &Action| matches!(action, Action::Quarantine { .. });
        let (&id, (_, _, finding)) = pc.findings().iter().next_back().map_or_else(
            || panic!("a finding, {case}"),
            |(id, found)| (id, found.clone()),
        );
        let position = finding.actions.iter().position(is_quarantine);
        // Before confirming, the user sees where it is, and that this cuts the internet off.
        assert!(
            finding.facts().any(|facts| facts.on_disk().text == taken),
            "{case}"
        );
        // Nor is it told as if it had been read now.
        assert_eq!(
            finding.unreadable_now(&finding.actions[position.expect("offered")]),
            Some(Unexamined::Held),
            "{case}"
        );
        assert!(
            finding
                .facts()
                .all(|facts| facts.unreadable_now().is_some()),
            "{case}"
        );
        assert!(
            finding.proxy_programs.contains(&WinPath::new(taken)),
            "{case}"
        );
        let mut folder = Folder(Vec::new());
        let done = pc.run(id, position.expect("offered"), &mut folder);
        assert_eq!(done, [Outcome::Done], "{case}");
        assert_eq!(folder.0, [(taken.to_owned(), content)], "{case}");
    }
}
