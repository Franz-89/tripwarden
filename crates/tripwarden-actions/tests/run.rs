use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use tripwarden_actions::{
    Done, Failure, Outcome, Phase, Plan, Record, Report, Skip, StepEvent, System, UndoReport,
    UndoResult, plan, resume, run, undo,
};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, ExclusionKind, FileFacts, Finding, Level, ProcessKey,
    Program, Sha256, Signature, Timestamp, WinPath,
};

const PATH: &str = r"C:\Users\user\Downloads\tool.exe";
const STEPS: usize = 5;
const FAILURES: [Failure; 6] = [
    Failure::AlreadyGone,
    Failure::Changed,
    Failure::Refused,
    Failure::Managed,
    Failure::NotAllowed,
    Failure::Other(5),
];

/// Everything that happened, in order: system calls and the records that were accepted.
#[derive(Debug, Clone, PartialEq)]
enum Entry {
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
    /// Numbers of the calls to `record` that fail.
    refused_records: HashSet<usize>,
    calls: usize,
    records: usize,
}

struct Fake<'a> {
    log: &'a RefCell<Vec<Entry>>,
    failing: &'a HashMap<usize, Failure>,
    calls: &'a mut usize,
}

impl Fake<'_> {
    fn answer(&mut self, entry: Entry) -> Result<Done, Failure> {
        self.log.borrow_mut().push(entry);
        let call = *self.calls;
        *self.calls += 1;
        match self.failing.get(&call) {
            Some(failure) => Err(*failure),
            None => Ok(Done {
                undo: Some(vec![call as u8]),
            }),
        }
    }
}

impl System for Fake<'_> {
    fn terminate(&mut self, process: &ProcessKey) -> Result<Done, Failure> {
        let done = self.answer(Entry::Call(Action::TerminateProcess(*process)));
        done.map(|_| Done { undo: None })
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<Done, Failure> {
        self.answer(Entry::Call(Action::Quarantine {
            path: path.clone(),
            sha256: *sha256,
        }))
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<Done, Failure> {
        self.answer(Entry::Call(Action::RemoveAutostart(entry.clone())))
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<Done, Failure> {
        self.answer(Entry::Call(Action::RemoveExclusion {
            kind,
            value: value.into(),
        }))
    }

    fn enable_defender(&mut self) -> Result<Done, Failure> {
        self.answer(Entry::Call(Action::EnableDefender))
    }

    fn undo(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.answer(Entry::Undo(data.to_vec())).map(drop)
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

    /// Every system call comes right after the accepted record that announces it.
    fn assert_every_call_was_announced(&self) {
        let log = self.log.borrow();
        for (index, entry) in log.iter().enumerate() {
            let before = index.checked_sub(1).map(|i| &log[i]);
            match entry {
                Entry::Call(action) => assert!(
                    matches!(before, Some(Entry::Saved(r))
                        if r.event == StepEvent::Started && r.action == *action),
                    "unannounced call: {log:?}"
                ),
                Entry::Undo(_) => assert!(
                    matches!(before, Some(Entry::Saved(r)) if r.event == StepEvent::UndoStarted),
                    "unannounced undo: {log:?}"
                ),
                Entry::Saved(_) => {}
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
        path: WinPath::new(PATH),
        sha256: Some(Sha256([1; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
    };
    let finding = Finding {
        id: 9,
        level: Level::High,
        clues: Vec::new(),
        programs: vec![Program {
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
const HALF: UndoResult = UndoResult::Skipped(Skip::Interrupted);

#[test]
fn each_step_is_recorded_before_and_after() {
    let mut world = World::default();
    let report = world.run(&full_plan());

    let mut expected = Vec::new();
    for (step, action) in actions().into_iter().enumerate() {
        let number = step as u32;
        let undo = (step > 0).then(|| vec![step as u8]);
        expected.push(Entry::Saved(record(number, StepEvent::Started)));
        expected.push(Entry::Call(action));
        expected.push(Entry::Saved(record(
            number,
            StepEvent::Finished(Outcome::Done(Done { undo })),
        )));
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
            // The data that the history lost is still in the report.
            let undo = (step > 0).then(|| vec![step as u8]);
            assert_eq!(
                report.steps[step].outcome,
                Some(Outcome::Done(Done { undo }))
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
        // Only the finished steps that have data, last first; step 0 closed a process.
        let expected: Vec<Vec<u8>> = (1..cut / 2).rev().map(|step| vec![step as u8]).collect();
        assert_eq!(world.undone(), expected, "cut {cut}");
        assert_eq!(report.succeeded(), cut % 2 == 0);
        world.assert_every_call_was_announced();
    }
}

#[test]
fn an_interrupted_step_can_be_settled_by_recording_its_end() {
    let mut history = good_history();
    history.truncate(3);
    history.push(record(
        1,
        StepEvent::Finished(Outcome::Done(Done {
            undo: Some(vec![7]),
        })),
    ));
    assert!(resume(&history).is_empty());
    let mut world = World::default();
    assert!(world.undo(&history, None).succeeded());
    assert_eq!(world.undone(), [vec![7]]);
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
fn an_undo_is_never_repeated_after_a_record_fails_or_an_interruption() {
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
        again.undo(&history, None);
        let mut all = world.undone();
        all.extend(again.undone());
        all.sort();
        assert_eq!(all, [vec![1], vec![2], vec![3], vec![4]], "call {refused}");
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
        let report = again.undo(&history, None);
        let expected: Vec<Vec<u8>> = (1..=4 - cut.div_ceil(2))
            .rev()
            .map(|step| vec![step as u8])
            .collect();
        assert_eq!(again.undone(), expected, "cut {cut}");
        assert_eq!(report.succeeded(), cut % 2 == 0);
        if cut % 2 == 1 {
            assert!(results(&report).contains(&(4 - (cut / 2) as u32, HALF)));
        }
    }
}

#[test]
fn a_damaged_history_is_read_prudently() {
    let done = |undo: u8| {
        StepEvent::Finished(Outcome::Done(Done {
            undo: Some(vec![undo]),
        }))
    };
    let only = |history: &[Record]| {
        let mut world = World::default();
        let report = world.undo(history, None);
        (results(&report), world.undone())
    };

    // The start is missing, but the outcome proves what was done.
    assert_eq!(only(&[record(1, done(1))]), (vec![(1, OK)], vec![vec![1]]));
    // Lines repeated: the first data is the one that describes the original state.
    assert_eq!(
        only(&[record(1, done(1)), record(1, done(1)), record(1, done(2))]),
        (vec![(1, OK)], vec![vec![1]])
    );
    // Started again without an end.
    assert_eq!(
        only(&[record(1, done(1)), record(1, StepEvent::Started)]),
        (vec![(1, HALF)], vec![])
    );
    // A restore stays a restore, whatever comes later.
    assert_eq!(
        only(&[
            record(1, StepEvent::UndoFinished(Ok(()))),
            record(1, done(1)),
            record(1, StepEvent::UndoStarted),
        ]),
        (vec![(1, ALREADY)], vec![])
    );
    // Undo records about a step that never ran.
    assert_eq!(
        only(&[record(2, StepEvent::UndoStarted)]),
        (vec![(2, HALF)], vec![])
    );
    // A closed process cannot come back, even if a record claims to have the data.
    assert_eq!(only(&[record(0, done(1))]), (vec![(0, NOTHING)], vec![]));
    // Two different actions under one number.
    let mut other = record(1, StepEvent::Started);
    other.action = Action::EnableDefender;
    let damaged = vec![(1, UndoResult::Skipped(Skip::Damaged))];
    assert_eq!(
        only(&[record(1, done(1)), other.clone()]),
        (damaged.clone(), vec![])
    );
    assert_eq!(
        only(&[other.clone(), record(1, done(1))]),
        (damaged, vec![])
    );
    assert_eq!(resume(&[other.clone(), record(1, done(1))]), []);
    assert_eq!(resume(&[record(1, done(1)), other]).len(), 1);

    let mut far = record(1, done(1));
    far.step = u32::MAX;
    assert_eq!(only(&[far]).0, [(u32::MAX, OK)]);
}

#[test]
fn no_mix_of_records_makes_an_undo_happen_twice() {
    let events = [
        StepEvent::Started,
        StepEvent::Finished(Outcome::Done(Done {
            undo: Some(vec![1]),
        })),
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
}
