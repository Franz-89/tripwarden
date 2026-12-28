use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use tripwarden_actions::{
    Answer, Failure, Job, Outcome, Phase, Plan, Record, Report, Running, Skip, StepEvent, System,
    UndoReport, UndoResult, Undoing, plan, resume, run, undo,
};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, ExclusionKind, FileFacts, Finding, Level, ProcessKey,
    Program, Sha256, Signature, Timestamp, WinPath,
};

const PATH: &str = r"C:\Users\user\Downloads\tool.exe";
const STEPS: usize = 5;
const FAILURES: [Failure; 7] = [
    Failure::AlreadyGone,
    Failure::Changed,
    Failure::Refused,
    Failure::Redirected,
    Failure::Managed,
    Failure::NotAllowed,
    Failure::Other(5),
];

/// Everything that happened, in order: system calls and the records that were accepted.
#[derive(Debug, Clone, PartialEq)]
enum Entry {
    Prepare(Action),
    Call(Action),
    Undo(Vec<u8>),
    Saved(Record),
}

/// A system that answers as scripted and a history that refuses the chosen calls.
#[derive(Default)]
struct World {
    log: RefCell<Vec<Entry>>,
    /// Failure of the n-th system call, actions and undos counted together.
    failing: HashMap<usize, Failure>,
    /// Failure of the n-th call to `prepare`.
    unreadable: HashMap<usize, Failure>,
    prepares: usize,
    /// Numbers of the calls to `record` that fail.
    refused_records: HashSet<usize>,
    calls: usize,
    records: usize,
}

struct Fake<'a> {
    log: &'a RefCell<Vec<Entry>>,
    failing: &'a HashMap<usize, Failure>,
    calls: &'a mut usize,
    unreadable: &'a HashMap<usize, Failure>,
    prepares: &'a mut usize,
}

impl Fake<'_> {
    fn answer(&mut self, entry: Entry) -> Result<(), Failure> {
        self.log.borrow_mut().push(entry);
        let call = *self.calls;
        *self.calls += 1;
        match self.failing.get(&call) {
            Some(failure) => Err(*failure),
            None => Ok(()),
        }
    }
}

impl System for Fake<'_> {
    /// The data is the number of the call, which is the number of the step.
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        self.log.borrow_mut().push(Entry::Prepare(action.clone()));
        let number = *self.prepares;
        *self.prepares += 1;
        match self.unreadable.get(&number) {
            Some(failure) => Err(*failure),
            None => {
                Ok((!matches!(action, Action::TerminateProcess(_))).then(|| vec![number as u8]))
            }
        }
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        self.answer(Entry::Call(Action::TerminateProcess(*process)))
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        self.answer(Entry::Call(Action::Quarantine {
            path: path.clone(),
            sha256: *sha256,
        }))
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        self.answer(Entry::Call(Action::RemoveAutostart(entry.clone())))
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        self.answer(Entry::Call(Action::RemoveExclusion {
            kind,
            value: value.into(),
        }))
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        self.answer(Entry::Call(Action::EnableDefender))
    }

    fn undo(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.answer(Entry::Undo(data.to_vec()))
    }
}

impl World {
    fn with<T>(
        &mut self,
        act: impl FnOnce(&mut Fake, &mut dyn FnMut(&Record) -> Result<(), ()>) -> T,
    ) -> T {
        let mut system = Fake {
            log: &self.log,
            failing: &self.failing,
            calls: &mut self.calls,
            unreadable: &self.unreadable,
            prepares: &mut self.prepares,
        };
        let (log, refused, records) = (&self.log, &self.refused_records, &mut self.records);
        act(&mut system, &mut |record| {
            let number = *records;
            *records += 1;
            if refused.contains(&number) {
                return Err(());
            }
            log.borrow_mut().push(Entry::Saved(record.clone()));
            Ok(())
        })
    }

    fn run(&mut self, plan: &Plan) -> Report {
        self.with(|system, record| run(plan, system, record))
    }

    fn undo(&mut self, history: &[Record], steps: Option<&[u32]>) -> UndoReport {
        self.with(|system, record| undo(history, steps, system, record))
    }

    fn history(&self) -> Vec<Record> {
        self.log
            .borrow()
            .iter()
            .filter_map(|entry| match entry {
                Entry::Saved(record) => Some(record.clone()),
                _ => None,
            })
            .collect()
    }

    /// The data passed to `undo`, in order.
    fn undone(&self) -> Vec<Vec<u8>> {
        self.log
            .borrow()
            .iter()
            .filter_map(|entry| match entry {
                Entry::Undo(data) => Some(data.clone()),
                _ => None,
            })
            .collect()
    }

    /// Every change comes right after the accepted record that announces it.
    fn assert_every_call_was_announced(&self) {
        let log = self.log.borrow();
        for (index, entry) in log.iter().enumerate() {
            let before = index.checked_sub(1).map(|i| &log[i]);
            match entry {
                Entry::Call(action) => assert!(
                    matches!(before, Some(Entry::Saved(r))
                        if matches!(r.event, StepEvent::Started { .. }) && r.action == *action),
                    "unannounced call: {log:?}"
                ),
                Entry::Undo(_) => assert!(
                    matches!(before, Some(Entry::Saved(r)) if r.event == StepEvent::UndoStarted),
                    "unannounced undo: {log:?}"
                ),
                Entry::Prepare(_) | Entry::Saved(_) => {}
            }
        }
    }
}

/// One action of every kind, in the order they run: step 0 closes a process.
fn actions() -> [Action; STEPS] {
    [
        Action::TerminateProcess(ProcessKey {
            pid: 100,
            started: Timestamp(1),
        }),
        Action::Quarantine {
            path: WinPath::new(PATH),
            sha256: Sha256([1; 32]),
        },
        Action::RemoveAutostart(AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Software\Run".into(),
            name: "demo".into(),
            command: PATH.into(),
            target: None,
        }),
        Action::RemoveExclusion {
            kind: ExclusionKind::Extension,
            value: "exe".into(),
        },
        Action::EnableDefender,
    ]
}

fn full_plan() -> Plan {
    let facts = FileFacts {
        real_path: None,
        path: WinPath::new(PATH),
        sha256: Some(Sha256([1; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    let finding = Finding {
        id: 9,
        level: Level::High,
        clues: Vec::new(),
        programs: vec![Program {
            command_omitted: 0,
            process: ProcessKey {
                pid: 100,
                started: Timestamp(1),
            },
            parent: None,
            image: Some(WinPath::new(PATH)),
            command_line: None,
            facts: Some(facts),
            suspected: false,
        }],
        files: Vec::new(),
        actions: actions().to_vec(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    };
    let plan = plan(&finding, &[0, 1, 2, 3, 4], r"C:\Windows").unwrap();
    assert_eq!(plan.steps().len(), STEPS);
    plan
}

/// The history of a run where everything worked.
fn good_history() -> Vec<Record> {
    let mut world = World::default();
    assert!(world.run(&full_plan()).succeeded());
    world.history()
}

fn record(step: u32, event: StepEvent) -> Record {
    Record {
        step,
        action: actions()[step as usize].clone(),
        event,
    }
}

fn results(report: &UndoReport) -> Vec<(u32, UndoResult)> {
    report.steps.iter().map(|s| (s.step, s.result)).collect()
}

const OK: UndoResult = UndoResult::Finished(Ok(()));
const NOTHING: UndoResult = UndoResult::Skipped(Skip::NothingToRestore);
const ALREADY: UndoResult = UndoResult::Skipped(Skip::AlreadyUndone);

/// The start of a step whose original state is `data`.
fn started(data: u8) -> StepEvent {
    StepEvent::Started {
        undo: Some(vec![data]),
    }
}

const DONE: StepEvent = StepEvent::Finished(Outcome::Done);

#[test]
fn each_step_is_recorded_before_and_after() {
    let mut world = World::default();
    let report = world.run(&full_plan());

    let mut expected = Vec::new();
    for (step, action) in actions().into_iter().enumerate() {
        let number = step as u32;
        let undo = (step > 0).then(|| vec![step as u8]);
        expected.push(Entry::Prepare(action.clone()));
        expected.push(Entry::Saved(record(number, StepEvent::Started { undo })));
        expected.push(Entry::Call(action));
        expected.push(Entry::Saved(record(number, DONE)));
    }
    assert_eq!(*world.log.borrow(), expected);
    assert!(report.succeeded());
    assert_eq!(report.finding, 9);
    for (step, entry) in report.steps.iter().enumerate() {
        assert_eq!(entry.step as usize, step);
        assert_eq!(entry.action, actions()[step]);
        assert_eq!(entry.positions, [step]);
        assert!(entry.recorded);
    }
}

#[test]
fn an_empty_plan_does_nothing_and_succeeds() {
    let finding = Finding {
        id: 1,
        level: Level::Info,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions: Vec::new(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    };
    let mut world = World::default();
    let report = world.run(&plan(&finding, &[], r"C:\Windows").unwrap());
    assert!(report.succeeded() && report.steps.is_empty());
    assert!(world.log.borrow().is_empty());
    assert!(resume(&[]).is_empty());
    let undone = world.undo(&[], None);
    assert!(undone.succeeded() && undone.steps.is_empty());
}

#[test]
fn a_refused_action_means_not_everything_succeeded() {
    let mut finding = Finding {
        id: 1,
        level: Level::High,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions: vec![actions()[0].clone(), Action::EnableDefender],
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    };
    finding.programs.clear();
    let report = World::default().run(&plan(&finding, &[0, 1], r"C:\Windows").unwrap());
    assert_eq!(report.steps.len(), 1);
    assert_eq!(report.refused.len(), 1);
    assert!(!report.succeeded());
}

#[test]
fn a_failing_step_never_stops_the_others() {
    for failing in 0..STEPS {
        for failure in FAILURES {
            let mut world = World {
                failing: [(failing, failure)].into(),
                ..World::default()
            };
            let report = world.run(&full_plan());

            let gone = failure == Failure::AlreadyGone;
            let expected = if gone {
                Outcome::AlreadyGone
            } else {
                Outcome::Failed(failure)
            };
            assert_eq!(world.calls, STEPS);
            assert_eq!(report.steps[failing].outcome, Some(expected.clone()));
            assert_eq!(report.succeeded(), gone);
            assert!(
                world
                    .history()
                    .contains(&record(failing as u32, StepEvent::Finished(expected)))
            );
            assert!(resume(&world.history()).is_empty());

            let undone = world.undo(&world.history(), None);
            assert_eq!(results(&undone)[STEPS - 1 - failing].1, NOTHING);
            assert!(undone.succeeded());
        }
    }
}

#[test]
fn every_step_failing_is_reported() {
    let mut world = World {
        failing: (0..STEPS).map(|call| (call, Failure::Refused)).collect(),
        ..World::default()
    };
    let report = world.run(&full_plan());
    assert!(
        report
            .steps
            .iter()
            .all(|s| s.outcome == Some(Outcome::Failed(Failure::Refused)) && s.recorded)
    );
    assert!(!report.succeeded());
}

#[test]
fn a_record_that_fails_is_visible_wherever_it_happens() {
    // Two records per step: even calls come before the step, odd calls after it.
    for refused in 0..2 * STEPS {
        let mut world = World {
            refused_records: [refused].into(),
            ..World::default()
        };
        let report = world.run(&full_plan());
        let step = refused / 2;
        let before = refused % 2 == 0;

        world.assert_every_call_was_announced();
        assert!(!report.succeeded());
        assert_eq!(world.calls, if before { STEPS - 1 } else { STEPS });
        for (index, entry) in report.steps.iter().enumerate() {
            assert_eq!(entry.recorded, index != step, "call {refused}");
            assert_eq!(entry.outcome.is_none(), before && index == step);
        }
        let half: Vec<u32> = resume(&world.history()).iter().map(|i| i.step).collect();
        if before {
            assert!(half.is_empty());
        } else {
            assert_eq!(half, [step as u32]);
            // Only the outcome is lost: the data to undo with was written down before.
            assert_eq!(report.steps[step].outcome, Some(Outcome::Done));
            let undo = (step > 0).then(|| vec![step as u8]);
            assert!(
                world
                    .history()
                    .contains(&record(step as u32, StepEvent::Started { undo }))
            );
        }
    }
}

#[test]
fn nothing_runs_when_nothing_can_be_recorded() {
    let mut world = World {
        refused_records: (0..100).collect(),
        ..World::default()
    };
    let report = world.run(&full_plan());
    assert_eq!(world.calls, 0);
    assert!(
        report
            .steps
            .iter()
            .all(|s| s.outcome.is_none() && !s.recorded)
    );
    assert!(!report.succeeded());
}

#[test]
fn an_interrupted_run_shows_the_step_that_was_in_progress() {
    let history = good_history();
    for cut in 0..=history.len() {
        let seen = &history[..cut];
        let half = resume(seen);
        if cut % 2 == 1 {
            assert_eq!(half.len(), 1);
            assert_eq!(half[0].step as usize, cut / 2);
            assert_eq!(half[0].action, actions()[cut / 2]);
            assert_eq!(half[0].phase, Phase::Execution);
        } else {
            assert!(half.is_empty());
        }

        let mut world = World::default();
        let report = world.undo(seen, None);
        // Every started step that has data, half done or not; step 0 closed a process.
        let expected: Vec<Vec<u8>> = (1..cut.div_ceil(2))
            .rev()
            .map(|step| vec![step as u8])
            .collect();
        assert_eq!(world.undone(), expected, "cut {cut}");
        assert!(report.succeeded(), "cut {cut}");
        world.assert_every_call_was_announced();
    }
}

#[test]
fn an_interrupted_step_can_be_settled_by_recording_its_end() {
    let mut history = good_history();
    history.truncate(3);
    history.push(record(1, DONE));
    assert!(resume(&history).is_empty());
    let mut world = World::default();
    assert!(world.undo(&history, None).succeeded());
    assert_eq!(world.undone(), [vec![1]]);
}

#[test]
fn undo_goes_backwards_and_happens_once() {
    let mut history = good_history();
    let mut world = World::default();
    let report = world.undo(&history, None);
    assert_eq!(
        results(&report),
        [(4, OK), (3, OK), (2, OK), (1, OK), (0, NOTHING)]
    );
    assert!(report.succeeded());
    assert_eq!(world.undone(), [vec![4], vec![3], vec![2], vec![1]]);
    world.assert_every_call_was_announced();

    history.extend(world.history());
    let mut again = World::default();
    let report = again.undo(&history, None);
    assert_eq!(
        results(&report),
        [
            (4, ALREADY),
            (3, ALREADY),
            (2, ALREADY),
            (1, ALREADY),
            (0, NOTHING)
        ]
    );
    assert!(report.succeeded() && again.log.borrow().is_empty());
}

#[test]
fn undo_can_be_limited_to_some_steps() {
    let mut history = good_history();
    let mut world = World::default();
    let report = world.undo(&history, Some(&[1, 3, 3, 8]));
    assert_eq!(
        results(&report),
        [(8, UndoResult::Skipped(Skip::Unknown)), (3, OK), (1, OK)]
    );
    assert_eq!(report.steps[0].action, None);
    assert_eq!(report.steps[1].action, Some(actions()[3].clone()));
    assert!(!report.succeeded());

    history.extend(world.history());
    let mut rest = World::default();
    assert!(rest.undo(&history, None).succeeded());
    assert_eq!(rest.undone(), [vec![4], vec![2]]);
}

#[test]
fn a_failed_undo_can_be_retried() {
    for failure in FAILURES {
        let mut history = good_history();
        let mut world = World {
            failing: [(0, failure)].into(),
            ..World::default()
        };
        let report = world.undo(&history, None);
        // Something that is gone cannot be restored, so here it is a failure like any other.
        assert_eq!(results(&report)[0], (4, UndoResult::Finished(Err(failure))));
        assert_eq!(results(&report)[1], (3, OK));
        assert!(!report.succeeded());

        history.extend(world.history());
        let mut again = World::default();
        assert!(again.undo(&history, None).succeeded());
        assert_eq!(again.undone(), [vec![4]]);
    }
}

#[test]
fn only_an_undo_without_a_recorded_success_is_tried_again() {
    // Eight records: before and after each of the four undos.
    for refused in 0..8 {
        let mut history = good_history();
        let mut world = World {
            refused_records: [refused].into(),
            ..World::default()
        };
        let report = world.undo(&history, None);
        world.assert_every_call_was_announced();
        assert!(!report.succeeded());
        let step = 4 - (refused / 2) as u32;
        let failed: Vec<u32> = report
            .steps
            .iter()
            .filter(|s| !s.recorded)
            .map(|s| s.step)
            .collect();
        assert_eq!(failed, [step]);

        history.extend(world.history());
        let mut again = World::default();
        assert!(again.undo(&history, None).succeeded());
        // Whether it never ran or ran and nothing says so, only this step is left to restore.
        assert_eq!(again.undone(), [vec![step as u8]], "call {refused}");
    }

    // The same history cut before and after every record of the undo.
    let run_history = good_history();
    let mut world = World::default();
    world.undo(&run_history, None);
    let undo_history = world.history();
    for cut in 0..=undo_history.len() {
        let mut history = run_history.clone();
        history.extend_from_slice(&undo_history[..cut]);
        let half = resume(&history);
        if cut % 2 == 1 {
            assert_eq!(half.len(), 1);
            assert_eq!(half[0].step as usize, 4 - cut / 2);
            assert_eq!(half[0].phase, Phase::Undo);
        } else {
            assert!(half.is_empty());
        }
        let mut again = World::default();
        assert!(again.undo(&history, None).succeeded(), "cut {cut}");
        let expected: Vec<Vec<u8>> = (1..=4 - cut / 2)
            .rev()
            .map(|step| vec![step as u8])
            .collect();
        assert_eq!(again.undone(), expected, "cut {cut}");
    }
}

#[test]
fn a_damaged_history_is_read_prudently() {
    let only = |history: &[Record]| {
        let mut world = World::default();
        let report = world.undo(history, None);
        (results(&report), world.undone())
    };
    let one = (vec![(1, OK)], vec![vec![1]]);
    let nothing = (vec![(1, NOTHING)], vec![]);

    // Without the start there is nothing to restore from.
    assert_eq!(only(&[record(1, DONE)]), nothing);
    // Lines repeated: the first data is the one that describes the original state.
    assert_eq!(
        only(&[
            record(1, started(1)),
            record(1, DONE),
            record(1, DONE),
            record(1, started(2)),
        ]),
        one
    );
    // An attempt that changed nothing does not hide an earlier one that did.
    assert_eq!(
        only(&[
            record(1, started(1)),
            record(1, DONE),
            record(1, StepEvent::Finished(Outcome::AlreadyGone)),
        ]),
        one
    );
    // Data that the system left unused.
    for outcome in [Outcome::AlreadyGone, Outcome::Failed(Failure::Refused)] {
        let history = [
            record(1, started(1)),
            record(1, StepEvent::Finished(outcome)),
        ];
        assert_eq!(only(&history), nothing);
    }
    // A restore stays a restore, whatever comes later.
    let restored = [
        record(1, StepEvent::UndoFinished(Ok(()))),
        record(1, started(1)),
        record(1, StepEvent::UndoStarted),
    ];
    assert_eq!(only(&restored), (vec![(1, ALREADY)], vec![]));
    assert_eq!(resume(&restored), []);
    // Undo records about a step that never ran.
    assert_eq!(
        only(&[record(2, StepEvent::UndoStarted)]),
        (vec![(2, NOTHING)], vec![])
    );
    // A closed process cannot come back, even if a record claims to have the data.
    assert_eq!(only(&[record(0, started(1))]), (vec![(0, NOTHING)], vec![]));
    // Two different actions under one number.
    let mut other = record(1, started(1));
    other.action = Action::EnableDefender;
    let damaged = vec![(1, UndoResult::Skipped(Skip::Damaged))];
    assert_eq!(
        only(&[record(1, started(1)), other.clone()]),
        (damaged.clone(), vec![])
    );
    assert_eq!(
        only(&[other.clone(), record(1, started(1))]),
        (damaged, vec![])
    );
    assert_eq!(resume(&[other.clone(), record(1, DONE)]), []);
    assert_eq!(resume(&[record(1, DONE), other]).len(), 1);

    let mut far = record(1, started(1));
    far.step = u32::MAX;
    assert_eq!(only(&[far]).0, [(u32::MAX, OK)]);
}

#[test]
fn no_mix_of_records_makes_a_successful_undo_happen_twice() {
    let events = [
        started(1),
        StepEvent::Started { undo: None },
        DONE,
        StepEvent::Finished(Outcome::Failed(Failure::Refused)),
        StepEvent::UndoStarted,
        StepEvent::UndoFinished(Ok(())),
        StepEvent::UndoFinished(Err(Failure::Refused)),
    ];
    // Every sequence of up to five records of one step.
    for length in 0..=5 {
        for mut code in 0..events.len().pow(length) {
            let mut history = Vec::new();
            for _ in 0..length {
                history.push(record(1, events[code % events.len()].clone()));
                code /= events.len();
            }
            resume(&history);
            let restored = history
                .iter()
                .any(|r| r.event == StepEvent::UndoFinished(Ok(())));
            let mut world = World::default();
            world.undo(&history, None);
            history.extend(world.history());
            world.undo(&history, None);
            assert!(
                world.undone().len() <= usize::from(!restored),
                "{history:?}"
            );
        }
    }
}

#[test]
fn records_survive_being_written_down() {
    let mut history = good_history();
    history.push(record(1, StepEvent::UndoStarted));
    history.push(record(1, StepEvent::UndoFinished(Err(Failure::Other(-1)))));
    history.push(record(1, StepEvent::Finished(Outcome::AlreadyGone)));
    let text = serde_json::to_string(&history).unwrap();
    let back: Vec<Record> = serde_json::from_str(&text).unwrap();
    assert_eq!(back, history);

    // Other crates store these: the shape is part of the contract.
    let shape = |event: StepEvent| serde_json::to_string(&event).unwrap();
    assert_eq!(shape(started(1)), r#"{"started":{"undo":[1]}}"#);
    assert_eq!(shape(DONE), r#"{"finished":"done"}"#);
}

#[test]
fn a_step_whose_original_cannot_be_read_does_not_run() {
    for failing in 0..STEPS {
        for failure in FAILURES {
            let mut world = World {
                unreadable: [(failing, failure)].into(),
                ..World::default()
            };
            let report = world.run(&full_plan());

            let outcome = if failure == Failure::AlreadyGone {
                Outcome::AlreadyGone
            } else {
                Outcome::Failed(failure)
            };
            assert_eq!(world.calls, STEPS - 1);
            assert_eq!(report.steps[failing].outcome, Some(outcome.clone()));
            assert!(report.steps[failing].recorded);
            assert_eq!(report.succeeded(), failure == Failure::AlreadyGone);
            let number = failing as u32;
            let history = world.history();
            assert!(history.contains(&record(number, StepEvent::Started { undo: None })));
            assert!(history.contains(&record(number, StepEvent::Finished(outcome))));
            assert!(resume(&history).is_empty());
            world.assert_every_call_was_announced();
        }
    }
}

/// A system with a real, small state: the names that start with Windows.
struct Autostarts(BTreeSet<String>);

impl System for Autostarts {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        match action {
            Action::RemoveAutostart(entry) if self.0.contains(&entry.name) => {
                Ok(Some(entry.name.clone().into_bytes()))
            }
            _ => Err(Failure::AlreadyGone),
        }
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        self.0.remove(&entry.name);
        Ok(())
    }

    fn undo(&mut self, data: &[u8]) -> Result<(), Failure> {
        let name = String::from_utf8(data.to_vec()).map_err(|_| Failure::Changed)?;
        self.0.insert(name);
        Ok(())
    }

    fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        Err(Failure::Refused)
    }
}

/// Runs the removal of the `demo` autostart and keeps only what was written before the PC stopped.
fn interrupted_removal(system: &mut Autostarts) -> Vec<Record> {
    let finding = Finding {
        id: 1,
        level: Level::High,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions: vec![actions()[2].clone()],
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    };
    let mut history = Vec::new();
    run(
        &plan(&finding, &[0], r"C:\Windows").unwrap(),
        system,
        |record| {
            if matches!(record.event, StepEvent::Finished(_)) {
                return Err(());
            }
            history.push(record.clone());
            Ok(())
        },
    );
    history
}

#[test]
fn a_change_without_a_recorded_outcome_can_be_taken_back() {
    let original: BTreeSet<String> = ["demo".into(), "other".into()].into();
    let mut system = Autostarts(original.clone());
    let mut history = interrupted_removal(&mut system);
    assert!(!system.0.contains("demo"));
    assert_eq!(resume(&history)[0].phase, Phase::Execution);

    let mut undone = Vec::new();
    let report = undo(&history, None, &mut system, |record| {
        undone.push(record.clone());
        Ok::<(), ()>(())
    });
    assert!(report.succeeded());
    assert_eq!(system.0, original);

    // Restored, so no longer half done, and not to be restored again.
    history.extend(undone);
    assert!(resume(&history).is_empty());
    let report = undo(&history, None, &mut system, |_| Ok::<(), ()>(()));
    assert_eq!(results(&report), [(0, ALREADY)]);
}

#[test]
fn undoing_a_change_that_never_happened_leaves_the_system_alone() {
    let original: BTreeSet<String> = ["demo".into(), "other".into()].into();
    // Stopped between the start record and the removal.
    let history = interrupted_removal(&mut Autostarts(original.clone()));
    let mut system = Autostarts(original.clone());
    assert!(undo(&history, None, &mut system, |_| Ok::<(), ()>(())).succeeded());
    assert_eq!(system.0, original);
}

#[test]
fn an_action_whose_outcome_is_not_known_stays_half_done() {
    // `WAIT_TIMEOUT`: it was given up on and may still happen. A panic: it may have changed
    // part of what it was about.
    for code in [258, 1359] {
        let mut world = World::default();
        // The second call is the quarantine.
        world.failing.insert(1, Failure::Other(code));
        let plan = full_plan();
        let report = world.run(&plan);
        let step = &report.steps[1];
        assert_eq!(step.outcome, Some(Outcome::Failed(Failure::Other(code))));
        assert!(!step.recorded && !report.succeeded());
        let ended = world.history().iter().any(|record| {
            record.step == step.step && matches!(record.event, StepEvent::Finished(_))
        });
        assert!(!ended, "an outcome nobody knows was recorded");
    }
}

/// Hands out jobs until the `count`-th, for which no answer comes, and leaves the rest.
fn run_until_lost(world: &mut World, count: usize) -> Report {
    world.with(|system, record| {
        let mut running = Running::new(full_plan());
        let mut next = running.next_job();
        for number in 0.. {
            let job = next.unwrap();
            if number == count {
                running.take(job.lost(), &mut *record);
                break;
            }
            next = running.take(job.run(system), &mut *record);
            next = next.or_else(|| running.next_job());
        }
        running.report()
    })
}

#[test]
fn a_job_without_an_answer_leaves_its_step_half_done_and_the_others_not_run() {
    for count in 0..2 * STEPS {
        let mut world = World::default();
        let report = run_until_lost(&mut world, count);
        assert!(!report.succeeded());
        assert_eq!(report.steps.len(), STEPS);
        world.assert_every_call_was_announced();
        let (lost, executing) = (count / 2, count % 2 == 1);
        for (number, step) in report.steps.iter().enumerate() {
            let expected = match number {
                _ if number < lost => (Some(Outcome::Done), true),
                // A preparation changes nothing: its step did not run, and that is known.
                _ if number == lost => (Some(Outcome::Failed(Failure::Other(258))), !executing),
                _ => (None, false),
            };
            assert_eq!((step.outcome.clone(), step.recorded), expected, "{count}");
        }
        let half_done: Vec<_> = resume(&world.history())
            .iter()
            .map(|left| (left.step as usize, left.phase))
            .collect();
        let expected = executing.then_some((lost, Phase::Execution));
        assert_eq!(half_done, Vec::from_iter(expected), "{count}");
    }
}

#[test]
fn an_undo_whose_end_is_not_known_stays_half_done_and_is_tried_again() {
    let history = good_history();
    for failure in [Failure::Other(258), Failure::Other(1359)] {
        let mut world = World::default();
        world.failing.insert(0, failure);
        let report = world.undo(&history, Some(&[1]));
        assert_eq!(results(&report), [(1, UndoResult::Finished(Err(failure)))]);
        assert!(!report.steps[0].recorded);
        let all = [history.clone(), world.history()].concat();
        assert_eq!(resume(&all)[0].phase, Phase::Undo);
        assert!(world.undo(&all, Some(&[1])).succeeded());
    }
}

#[test]
fn the_answer_to_another_job_is_not_taken_for_a_success() {
    let mut records = Vec::new();
    let mut save = |record: &Record| {
        records.push(record.clone());
        Ok::<(), ()>(())
    };
    let mut running = Running::new(full_plan());
    assert!(matches!(running.next_job(), Some(Job::Prepare(_))));
    assert_eq!(running.take(Answer::Ended(Ok(())), &mut save), None);
    let job = running.take(Answer::Prepared(Ok(None)), &mut save);
    assert!(matches!(job, Some(Job::Execute(_))));
    assert_eq!(running.take(Answer::Measured(Vec::new()), &mut save), None);
    let report = running.report();
    let unknown = Some(Outcome::Failed(Failure::Other(258)));
    let outcomes: Vec<_> = report.steps.into_iter().map(|step| step.outcome).collect();
    assert_eq!(outcomes, [None, unknown, None, None, None]);

    let mut undoing = Undoing::new(&good_history(), Some(&[1]));
    // Nothing was handed out yet.
    undoing.take(Answer::Ended(Ok(())), &mut save);
    assert_eq!(undoing.next_job(&mut save), Some(Job::Undo(vec![1])));
    undoing.take(Answer::Prepared(Ok(None)), &mut save);
    let failed = UndoResult::Finished(Err(Failure::Other(258)));
    assert_eq!(results(&undoing.report()), [(1, failed)]);
    let events: Vec<_> = records.into_iter().map(|record| record.event).collect();
    assert_eq!(
        events,
        [StepEvent::Started { undo: None }, StepEvent::UndoStarted]
    );
}
