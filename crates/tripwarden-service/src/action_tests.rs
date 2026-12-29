//! Running and undoing actions on an imaginary PC, with a real store, and with one that fails.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tripwarden_actions::{Failure, System};
use tripwarden_core::{
    Action, AutostartEntry, Change, Clue, Event, EventKind, ExclusionKind, FileFacts, Finding,
    Level, ProcessKey, RuleId, Sha256, Signature, Subject, Timestamp, Weight, WinPath,
};
use tripwarden_protocol::{
    Caller, ErrorCode, Outcome, PageLimit, QuarantinedItem, Request, Response, Run, Setting, State,
    UndoResult,
};
use tripwarden_store::MAX_FINDINGS;

use crate::tests::{
    DAY, at, autostart, exclusion, news, notified, open, process, see, statuses, unsigned,
};
use crate::{Core, Output, Reply};

mod jobs;

/// What the actions can change.
#[derive(Debug, Clone, Default, PartialEq)]
struct Things {
    processes: BTreeSet<ProcessKey>,
    files: BTreeMap<String, Sha256>,
    containers: BTreeMap<u64, (String, Sha256)>,
    autostarts: Vec<AutostartEntry>,
    exclusions: Vec<String>,
}

/// A moment at which the service may be cut off: what is on the disk, and how the PC is.
struct Moment {
    dir: tempfile::TempDir,
    things: Things,
}

#[derive(Default)]
pub(crate) struct Pc {
    things: Things,
    next: u64,
    /// Kinds of action that fail, by a word of their name.
    failing: BTreeMap<&'static str, Failure>,
    /// Actions, undos and deletions carried out or refused.
    calls: u32,
    /// The size of a container cannot be read.
    no_sizes: bool,
    /// The folder of the store, copied before and after every call.
    watched: Option<PathBuf>,
    moments: Vec<Moment>,
}

impl Pc {
    /// A PC with one process.
    pub(crate) fn running(process: ProcessKey) -> Self {
        let mut pc = Self::default();
        pc.things.processes.insert(process);
        pc
    }

    pub(crate) fn is_running(&self, process: ProcessKey) -> bool {
        self.things.processes.contains(&process)
    }

    /// A PC with one file.
    pub(crate) fn holding(path: &str, content: Sha256) -> Self {
        let mut pc = Self::default();
        pc.things.files.insert(path.into(), content);
        pc
    }

    fn restarted(things: Things) -> Self {
        Self {
            things,
            next: 1_000,
            ..Self::default()
        }
    }

    fn moment(&mut self) {
        if let Some(from) = &self.watched {
            let dir = tempfile::tempdir().unwrap();
            for file in fs::read_dir(from).unwrap() {
                let file = file.unwrap();
                fs::copy(file.path(), dir.path().join(file.file_name())).unwrap();
            }
            let things = self.things.clone();
            self.moments.push(Moment { dir, things });
        }
    }

    fn change(
        &mut self,
        name: &str,
        change: impl FnOnce(&mut Things) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.calls += 1;
        self.moment();
        let result = match self.failing.get(name) {
            Some(&failure) => Err(failure),
            None => change(&mut self.things),
        };
        self.moment();
        result
    }
}

fn number(undo: &Value, key: &str) -> Option<u64> {
    undo.get(key)?.as_u64()
}

impl System for Pc {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        self.moment();
        let undo = match action {
            Action::TerminateProcess(_) | Action::EnableDefender => return Ok(None),
            Action::Quarantine { path, sha256 } => {
                self.next += 1;
                json!({ "item": self.next, "path": path.text, "sha256": sha256 })
            }
            Action::RemoveAutostart(entry) => json!({ "autostart": entry }),
            Action::RemoveExclusion { value, .. } => json!({ "exclusion": value }),
        };
        Ok(Some(serde_json::to_vec(&undo).unwrap()))
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        self.change("terminate", |things| {
            let found = things.processes.remove(process);
            found.then_some(()).ok_or(Failure::AlreadyGone)
        })
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        let item = self.next;
        self.change("quarantine", |things| {
            let found = things.files.get(&path.text).ok_or(Failure::AlreadyGone)?;
            if found != sha256 {
                return Err(Failure::Changed);
            }
            things.files.remove(&path.text);
            things.containers.insert(item, (path.text.clone(), *sha256));
            Ok(())
        })
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        self.change("autostart", |things| {
            let place = things.autostarts.iter().position(|other| other == entry);
            things.autostarts.remove(place.ok_or(Failure::AlreadyGone)?);
            Ok(())
        })
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, value: &str) -> Result<(), Failure> {
        self.change("exclusion", |things| {
            let place = things.exclusions.iter().position(|other| other == value);
            things.exclusions.remove(place.ok_or(Failure::AlreadyGone)?);
            Ok(())
        })
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        self.change("defender", |_| Ok(()))
    }

    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let undo: Value = serde_json::from_slice(undo).unwrap();
        self.change("undo", |things| {
            if let Some(item) = number(&undo, "item") {
                let path = undo["path"].as_str().unwrap();
                return match things.containers.remove(&item) {
                    Some((path, sha256)) => {
                        things.files.insert(path, sha256);
                        Ok(())
                    }
                    None if things.files.contains_key(path) => Ok(()),
                    None => Err(Failure::AlreadyGone),
                };
            }
            if let Some(entry) = undo.get("autostart") {
                let entry: AutostartEntry = serde_json::from_value(entry.clone()).unwrap();
                if !things.autostarts.contains(&entry) {
                    things.autostarts.push(entry);
                }
            }
            if let Some(value) = undo.get("exclusion").and_then(Value::as_str)
                && !things.exclusions.iter().any(|other| other == value)
            {
                things.exclusions.push(value.to_owned());
            }
            Ok(())
        })
    }

    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        let undo: Value = serde_json::from_slice(undo).unwrap();
        let item = number(&undo, "item").ok_or(Failure::Refused)?;
        if !self.things.containers.contains_key(&item) {
            return Err(Failure::AlreadyGone);
        }
        if self.no_sizes {
            return Err(Failure::NotAllowed);
        }
        Ok(100 + item)
    }

    fn discard(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let undo: Value = serde_json::from_slice(undo).unwrap();
        let item = number(&undo, "item").ok_or(Failure::Refused)?;
        self.change("discard", |things| {
            let found = things.containers.remove(&item);
            found.map(|_| ()).ok_or(Failure::AlreadyGone)
        })
    }
}

const FILE: &str = r"C:\Users\user\AppData\Local\Temp\a.exe";

/// A program that excludes the whole disk from Defender and starts with the PC: one finding,
/// with one action of each kind that can be undone, and one that cannot.
pub(crate) fn infect(core: &mut Core, now: Timestamp) -> Pc {
    let mut outputs = Vec::new();
    for kind in unsigned(10, "a.exe", 1) {
        outputs.extend(see(core, now, kind));
    }
    let mut things = Things::default();
    for mut kind in [
        exclusion(Change::Added, r"C:\"),
        autostart(Change::Added, "Demo"),
    ] {
        match &mut kind {
            EventKind::DefenderExclusion {
                suspects, value, ..
            } => {
                suspects.push(process(10));
                things.exclusions.push(value.clone());
            }
            EventKind::Autostart {
                suspects, entry, ..
            } => {
                suspects.push(process(10));
                things.autostarts.push(entry.clone());
            }
            _ => unreachable!(),
        }
        outputs.extend(see(core, now, kind));
    }
    assert!(!notified(&outputs).is_empty());
    things.processes.insert(process(10));
    things.files.insert(FILE.into(), Sha256([1; 32]));
    Pc {
        things,
        ..Pc::default()
    }
}

/// A core that may act, on an infected PC.
pub(crate) fn infected(dir: &Path) -> (Core, Pc) {
    let mut core = open(dir, at(0));
    allow(&mut core);
    let pc = infect(&mut core, at(1));
    core.tick(at(2));
    assert_eq!(finding(&core, 1).1.actions.len(), 4);
    (core, pc)
}

pub(crate) fn ask(
    core: &mut Core,
    pc: &mut Pc,
    now: Timestamp,
    request: Request,
) -> (Response, Vec<Output>) {
    let (reply, outputs) = core.handle(&request, Caller::Administrator, now);
    let (mut answers, outputs) = act(core, pc, now, outputs);
    let response = match reply {
        Reply::Now(response) => response,
        Reply::Later(number) => {
            let place = answers.iter().position(|(request, _)| *request == number);
            answers
                .remove(place.expect("the answer comes with the last job"))
                .1
        }
    };
    assert_eq!(answers, []);
    (response, outputs)
}

/// Does on `pc` what the core asks for, until it asks for nothing more. Returns the answers to
/// the requests that waited for it, and the other outputs.
fn act(
    core: &mut Core,
    pc: &mut Pc,
    now: Timestamp,
    outputs: Vec<Output>,
) -> (Vec<(u64, Response)>, Vec<Output>) {
    let mut outputs = VecDeque::from(outputs);
    let (mut answers, mut others) = (Vec::new(), Vec::new());
    while let Some(output) = outputs.pop_front() {
        match output {
            Output::Job(job) => outputs.extend(core.job_done(job.run(pc), now)),
            Output::Answer { request, response } => answers.push((request, response)),
            other => others.push(other),
        }
    }
    (answers, others)
}

/// A second passes, and what the core asks for then is done.
fn tick(core: &mut Core, pc: &mut Pc, now: Timestamp) -> Vec<Output> {
    let outputs = core.tick(now);
    let (answers, outputs) = act(core, pc, now, outputs);
    assert_eq!(answers, []);
    outputs
}

pub(crate) fn allow(core: &mut Core) {
    let request = Request::ChangeSetting(Setting::ObserveOnly(false));
    let (response, _) = ask(core, &mut Pc::default(), at(0), request);
    assert_eq!(response, Response::Done);
}

pub(crate) fn finding(core: &Core, id: u64) -> (u64, Finding) {
    let stored = core.archive.finding(id).unwrap().unwrap();
    (stored.entry.revision, stored.finding)
}

fn state(core: &mut Core, id: u64) -> State {
    match ask(core, &mut Pc::default(), at(0), Request::Finding { id }).0 {
        Response::Finding(view) => view.state,
        other => panic!("{other:?}"),
    }
}

/// Runs the actions at `positions` of a finding as it is now.
pub(crate) fn run_some(
    core: &mut Core,
    pc: &mut Pc,
    now: Timestamp,
    id: u64,
    actions: Vec<u32>,
) -> (Response, Vec<Output>) {
    let revision = finding(core, id).0;
    let request = Request::RunActions {
        finding: id,
        revision,
        actions,
    };
    ask(core, pc, now, request)
}

fn run_all(core: &mut Core, pc: &mut Pc, now: Timestamp) -> (Response, Vec<Output>) {
    let count = u32::try_from(finding(core, 1).1.actions.len()).unwrap();
    run_some(core, pc, now, 1, (0..count).collect())
}

fn ran(response: Response) -> Run {
    match response {
        Response::Ran(run) => run,
        other => panic!("{other:?}"),
    }
}

fn outcomes(run: &Run) -> Vec<Option<Outcome>> {
    run.steps.iter().map(|step| step.outcome).collect()
}

fn history(core: &mut Core) -> Vec<Run> {
    let request = Request::History {
        cursor: None,
        limit: PageLimit::new(100).unwrap(),
    };
    match ask(core, &mut Pc::default(), at(0), request).0 {
        Response::History(page) => page.items,
        other => panic!("{other:?}"),
    }
}

fn quarantine(core: &mut Core, pc: &mut Pc) -> Vec<QuarantinedItem> {
    let request = Request::QuarantineList {
        cursor: None,
        limit: PageLimit::new(100).unwrap(),
    };
    match ask(core, pc, at(0), request).0 {
        Response::QuarantineList(page) => page.items,
        other => panic!("{other:?}"),
    }
}

fn undo(core: &mut Core, pc: &mut Pc, run: u64, steps: Vec<u32>) -> (Response, Vec<Output>) {
    ask(core, pc, at(50), Request::Undo { run, steps })
}

fn undone(response: Response) -> Vec<(u32, Option<tripwarden_protocol::Failure>)> {
    match response {
        Response::Undone(results) => results
            .into_iter()
            .map(|UndoResult { step, failed }| (step, failed))
            .collect(),
        other => panic!("{other:?}"),
    }
}

const DONE: Option<Outcome> = Some(Outcome::Done);
const REFUSED: Option<Outcome> = Some(Outcome::Failed(tripwarden_protocol::Failure::Refused));

// --- Running ------------------------------------------------------------------------------------

#[test]
fn every_action_done_resolves_the_finding_until_something_new_happens() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let (response, outputs) = run_all(&mut core, &mut pc, at(10));
    let run = ran(response);
    assert_eq!((run.finding, run.at), (1, at(10)));
    assert_eq!(outcomes(&run), [DONE; 4]);
    let can_undo: Vec<bool> = run.steps.iter().map(|step| step.can_undo).collect();
    assert_eq!(can_undo, [false, true, true, true]);
    assert!(run.steps.iter().all(|step| !step.undone));
    assert_eq!(pc.things.containers.len(), 1);
    let left = Things {
        containers: pc.things.containers.clone(),
        ..Things::default()
    };
    assert_eq!(pc.things, left);
    assert_eq!(news(&outputs)[0].state, State::Resolved);
    assert_eq!(statuses(&outputs)[0].open_high, 0);
    assert_eq!(history(&mut core), std::slice::from_ref(&run));

    // The collector sees the effects: the rules propose less, and the finding stays closed.
    let ended = EventKind::ProcessEnded {
        process: process(10),
    };
    for kind in [
        ended,
        exclusion(Change::Removed, r"C:\"),
        autostart(Change::Removed, "Demo"),
    ] {
        let outputs = see(&mut core, at(11), kind);
        assert_eq!(notified(&outputs), []);
        // Asking for the finding would not let them wait.
        let state = core.findings.state(1);
        assert_eq!(state, Some(tripwarden_store::State::Resolved));
    }
    // All of it together, a minute after the last version.
    let outputs = core.tick(at(80));
    assert_eq!(news(&outputs).len(), 1);
    assert_eq!(notified(&outputs), []);
    assert_eq!(state(&mut core, 1), State::Resolved);
    // The rules do not know that the file is gone, and still propose it.
    assert_eq!(finding(&core, 1).1.actions.len(), 1);

    // It is back.
    let outputs = see(&mut core, at(100), autostart(Change::Added, "Demo"));
    assert_eq!(notified(&outputs), [(1, Level::High)]);
    assert_eq!(state(&mut core, 1), State::Open);

    assert!(core.close(at(101)));
    let mut core = open(dir.path(), at(102));
    assert_eq!(history(&mut core), [run]);
}

#[test]
fn nothing_runs_unless_the_request_is_about_what_the_user_saw() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut pc = infect(&mut core, at(1));
    let before = pc.things.clone();
    let (response, _) = run_all(&mut core, &mut pc, at(2));
    assert_eq!(response, Response::Error(ErrorCode::ObserveOnly));
    allow(&mut core);

    let (revision, _) = finding(&core, 1);
    let request = |finding, revision, actions| Request::RunActions {
        finding,
        revision,
        actions,
    };
    let code = |core: &mut Core, pc: &mut Pc, request| match ask(core, pc, at(3), request) {
        (Response::Error(code), outputs) => {
            assert_eq!(outputs, []);
            code
        }
        other => panic!("{other:?}"),
    };
    let invalid = ErrorCode::InvalidRequest;
    for (request, expected) in [
        (request(2, revision, vec![0]), ErrorCode::NotFound),
        (request(u64::MAX, revision, vec![0]), ErrorCode::NotFound),
        (request(1, revision - 1, vec![0]), ErrorCode::Changed),
        (request(1, u64::MAX, vec![0]), ErrorCode::Changed),
        (request(1, revision, Vec::new()), invalid),
        (request(1, revision, vec![4]), invalid),
        (request(1, revision, vec![0, u32::MAX]), invalid),
        (request(1, revision, (0..1_000_000).collect()), invalid),
    ] {
        assert_eq!(code(&mut core, &mut pc, request), expected);
    }
    // The finding changes between what the user saw and the request.
    let EventKind::ProcessStarted { image, .. } = crate::tests::hidden_powershell(11) else {
        unreachable!()
    };
    let child = EventKind::ProcessStarted {
        process: process(11),
        parent: Some(process(10)),
        image,
        command_line: Some("powershell -w hidden".into()),
    };
    assert_eq!(news(&see(&mut core, at(4), child)).len(), 1);
    let old = request(1, revision, vec![0]);
    assert_eq!(code(&mut core, &mut pc, old), ErrorCode::Changed);
    // A closed finding is shown as it is, and has nothing to run.
    core.set_state(1, tripwarden_store::State::Resolved, at(5), &mut Vec::new())
        .unwrap();
    core.tick(at(6));
    let closed = request(1, finding(&core, 1).0, vec![0]);
    assert_eq!(code(&mut core, &mut pc, closed), invalid);

    assert_eq!((pc.things, pc.calls), (before, 0));
    assert_eq!(history(&mut core), []);
}

#[test]
fn an_action_asked_for_many_times_runs_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let (response, _) = run_some(&mut core, &mut pc, at(10), 1, vec![0; 1_000_000]);
    assert_eq!(ran(response).steps.len(), 1);
    assert_eq!(pc.calls, 1);
}

#[test]
fn a_finding_stays_open_until_every_action_is_done() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    pc.failing.insert("exclusion", Failure::Managed);
    let failed = Some(Outcome::Failed(tripwarden_protocol::Failure::Managed));
    let run = ran(run_all(&mut core, &mut pc, at(10)).0);
    assert_eq!(outcomes(&run), [DONE, DONE, DONE, failed]);
    assert!(!run.steps[3].can_undo);
    assert_eq!(state(&mut core, 1), State::Open);

    // The one that failed is done later, by itself.
    pc.failing.clear();
    let actions = finding(&core, 1).1.actions;
    let left = actions
        .iter()
        .position(|action| matches!(action, Action::RemoveExclusion { .. }))
        .unwrap();
    let left = vec![u32::try_from(left).unwrap()];
    let run = ran(run_some(&mut core, &mut pc, at(20), 1, left).0);
    assert_eq!(outcomes(&run), [DONE]);
    assert_eq!(state(&mut core, 1), State::Resolved);
    assert_eq!(history(&mut core).len(), 2);
}

#[test]
fn a_file_behind_a_link_that_was_not_followed_is_said_so() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    pc.failing.insert("quarantine", Failure::Redirected);
    let failed = Some(Outcome::Failed(tripwarden_protocol::Failure::Redirected));
    let run = ran(run_all(&mut core, &mut pc, at(10)).0);
    let steps = run.steps.iter().zip(outcomes(&run));
    let moves = steps.filter(|(step, _)| matches!(step.action, Action::Quarantine { .. }));
    let moves: Vec<_> = moves.map(|(_, outcome)| outcome).collect();
    assert_eq!(moves, [failed]);
    assert_eq!(state(&mut core, 1), State::Open);
    // Also in the history, read again from the disk.
    assert!(core.close(at(11)));
    let mut core = open(dir.path(), at(12));
    assert!(outcomes(&history(&mut core)[0]).contains(&failed));
}

#[test]
fn what_was_done_before_a_new_clue_does_not_count() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let actions = finding(&core, 1).1.actions;
    let of_kind = |wanted: fn(&Action) -> bool| {
        let place = actions.iter().position(wanted).unwrap();
        u32::try_from(place).unwrap()
    };
    let file = of_kind(|action| matches!(action, Action::Quarantine { .. }));
    ran(run_some(&mut core, &mut pc, at(10), 1, vec![file]).0);
    // The file is put back and started again.
    let [start, _] = unsigned(12, "a.exe", 1);
    let EventKind::ProcessStarted { image, .. } = start else {
        unreachable!()
    };
    let again = EventKind::ProcessStarted {
        process: ProcessKey {
            pid: 12,
            started: at(20),
        },
        parent: Some(process(10)),
        image,
        command_line: None,
    };
    see(&mut core, at(20), again);
    pc.things.files.insert(FILE.into(), Sha256([1; 32]));
    let actions = finding(&core, 1).1.actions;
    let others = (0u32..)
        .zip(&actions)
        .filter(|(_, action)| !matches!(action, Action::Quarantine { .. }))
        .map(|(place, _)| place);
    ran(run_some(&mut core, &mut pc, at(30), 1, others.collect()).0);
    assert_eq!(state(&mut core, 1), State::Open);
    ran(run_all(&mut core, &mut pc, at(40)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
    assert!(pc.things.files.is_empty());
}

/// A finding made by hand, as a damaged or tampered store could hold it.
fn made_up(actions: Vec<Action>) -> Finding {
    let facts = |path: &str| FileFacts {
        real_path: None,
        path: WinPath::new(path),
        sha256: Some(Sha256([1; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    Finding {
        id: 1,
        level: Level::High,
        clues: vec![Clue {
            rule: RuleId::RecurringDetection,
            weight: Weight::Strong,
            at: at(0),
            subject: Subject::Defender,
            detail: Some("Demo".into()),
            change: None,
        }],
        programs: Vec::new(),
        files: vec![facts(FILE), facts(r"C:\Windows\System32\demo.exe")],
        actions,
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

fn quarantine_of(path: &str) -> Action {
    Action::Quarantine {
        path: WinPath::new(path),
        sha256: Sha256([1; 32]),
    }
}

#[test]
fn a_forbidden_action_is_left_out_and_said_in_the_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    let actions = vec![
        quarantine_of(r"C:\Windows\System32\demo.exe"),
        quarantine_of(FILE),
    ];
    core.accept(made_up(actions.clone()), at(0), &mut Vec::new());
    let mut pc = Pc::default();
    for path in [FILE, r"C:\Windows\System32\demo.exe"] {
        pc.things.files.insert(path.into(), Sha256([1; 32]));
    }
    let run = ran(run_all(&mut core, &mut pc, at(1)).0);
    assert_eq!(outcomes(&run), [DONE, REFUSED]);
    assert_eq!(run.steps[1].action, actions[0]);
    assert!(!run.steps[1].can_undo);
    assert_eq!((pc.calls, pc.things.files.len()), (1, 1));
    assert_eq!(state(&mut core, 1), State::Open);
    assert_eq!(history(&mut core), [run]);
}

#[test]
fn a_finding_without_actions_is_closed_by_asking_for_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    core.accept(made_up(Vec::new()), at(0), &mut Vec::new());
    let mut pc = Pc::default();
    let (response, outputs) = run_some(&mut core, &mut pc, at(1), 1, Vec::new());
    assert_eq!(response, Response::Done);
    assert_eq!(news(&outputs)[0].state, State::Resolved);
    assert_eq!(history(&mut core), []);

    // The same version with a later clue, or with something to do, is not what was closed.
    let mut later = made_up(Vec::new());
    later.clues[0].at = at(2);
    let to_do = made_up(vec![quarantine_of(FILE)]);
    for (seconds, version) in [(100, later), (200, to_do)] {
        core.set_state(
            1,
            tripwarden_store::State::Resolved,
            at(seconds),
            &mut Vec::new(),
        )
        .unwrap();
        let mut outputs = Vec::new();
        core.accept(version, at(seconds + 1), &mut outputs);
        assert_eq!(notified(&outputs), [(1, Level::High)]);
        assert_eq!(state(&mut core, 1), State::Open);
    }
}

#[test]
fn a_finding_without_actions_stays_open_when_closing_it_does_not_reach_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    core.accept(made_up(Vec::new()), at(1), &mut Vec::new());
    core.archive.fault.sync = true;
    let mut pc = Pc::default();
    let (response, outputs) = run_some(&mut core, &mut pc, at(2), 1, Vec::new());
    assert_eq!(response, Response::Error(ErrorCode::Internal));
    assert_eq!(news(&outputs).len(), 0);
    assert_eq!(core.findings.state(1), Some(tripwarden_store::State::Open));

    core.archive.fault.sync = false;
    repair(&mut core, &mut pc, &mut 60);
    let (response, _) = run_some(&mut core, &mut pc, at(200), 1, Vec::new());
    assert_eq!(response, Response::Done);
    assert_eq!(state(&mut core, 1), State::Resolved);
}

#[test]
fn a_full_store_of_open_findings_does_not_stop_the_actions_that_empty_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    for number in 0..MAX_FINDINGS {
        see(
            &mut core,
            at(3),
            autostart(Change::Added, &number.to_string()),
        );
    }
    core.tick(at(4));
    assert!(core.archive.is_failing());
    ran(run_all(&mut core, &mut pc, at(5)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
    core.tick(at(20));
    assert!(!core.archive.is_failing());
}

// --- Undoing ------------------------------------------------------------------------------------

#[test]
fn undoing_restores_and_reopens() {
    use tripwarden_protocol::Failure;
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let before = pc.things.clone();
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;

    for (run, steps, expected) in [
        (run, Vec::new(), ErrorCode::InvalidRequest),
        (run, vec![4], ErrorCode::InvalidRequest),
        (run, vec![1, u32::MAX], ErrorCode::InvalidRequest),
        (run, (0..1_000_000).collect(), ErrorCode::InvalidRequest),
        (run + 1, vec![0], ErrorCode::NotFound),
        (0, vec![0], ErrorCode::NotFound),
        (u64::MAX, vec![0], ErrorCode::NotFound),
    ] {
        let (response, _) = undo(&mut core, &mut pc, run, steps);
        assert_eq!(response, Response::Error(expected));
    }
    assert_eq!(state(&mut core, 1), State::Resolved);

    // One, asked for many times.
    let calls = pc.calls;
    let (response, outputs) = undo(&mut core, &mut pc, run, vec![1; 1_000_000]);
    assert_eq!(undone(response), [(1, None)]);
    assert_eq!(pc.calls, calls + 1);
    assert_eq!(news(&outputs)[0].state, State::Open);
    assert_eq!(notified(&outputs), []);
    assert_eq!(pc.things.files, before.files);

    // All of them: the first closed a process, the second is undone already.
    let (response, _) = undo(&mut core, &mut pc, run, vec![3, 2, 1, 0]);
    let expected = [(0, Some(Failure::Refused)), (1, None), (2, None), (3, None)];
    assert_eq!(undone(response), expected);
    assert_eq!(pc.calls, calls + 3);
    let restored = Things {
        processes: BTreeSet::new(),
        ..before
    };
    assert_eq!(pc.things, restored);
    let past = history(&mut core);
    let steps = &past[0].steps;
    assert!(steps[1..].iter().all(|step| step.undone && !step.can_undo));
    assert_eq!(outcomes(&past[0]), [DONE; 4]);
    // What was undone is to be done again.
    ran(run_some(&mut core, &mut pc, at(60), 1, vec![0]).0);
    assert_eq!(state(&mut core, 1), State::Open);
    ran(run_all(&mut core, &mut pc, at(61)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
}

#[test]
fn an_undo_that_fails_says_why_and_can_be_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
    pc.failing.insert("undo", Failure::Changed);
    let (response, _) = undo(&mut core, &mut pc, run, vec![1]);
    let expected = [(1, Some(tripwarden_protocol::Failure::Changed))];
    assert_eq!(undone(response), expected);
    assert_eq!(state(&mut core, 1), State::Resolved);
    assert!(history(&mut core)[0].steps[1].can_undo);
    pc.failing.clear();
    // Not tried at all when it cannot be recorded.
    let calls = pc.calls;
    core.archive.fault.room = Some(0);
    let (response, _) = undo(&mut core, &mut pc, run, vec![1, 2]);
    assert_eq!(response, Response::Error(ErrorCode::StorageFull));
    assert_eq!(pc.calls, calls);
    core.archive.fault.room = None;
    let (response, _) = undo(&mut core, &mut pc, run, vec![1]);
    assert_eq!(undone(response), [(1, None)]);
}

#[test]
fn undoing_is_possible_while_only_observing() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
    let request = Request::ChangeSetting(Setting::ObserveOnly(true));
    ask(&mut core, &mut pc, at(11), request);
    let (response, _) = undo(&mut core, &mut pc, run, vec![2]);
    assert_eq!(undone(response), [(2, None)]);
}

#[test]
fn undoing_does_not_reopen_a_finding_that_became_part_of_another() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
    let mut other = made_up(Vec::new());
    other.id = 2;
    other.supersedes = vec![1];
    core.accept(other, at(11), &mut Vec::new());
    assert_eq!(state(&mut core, 1), State::Resolved);
    let (response, _) = undo(&mut core, &mut pc, run, vec![1]);
    assert_eq!(undone(response), [(1, None)]);
    // The other one speaks for it.
    assert_eq!(state(&mut core, 1), State::Resolved);
    assert_eq!(state(&mut core, 2), State::Open);
}

// --- History and quarantine ---------------------------------------------------------------------

/// Quarantines `count` files, one run for each.
fn quarantined(dir: &Path, count: u8) -> (Core, Pc) {
    let mut core = open(dir, at(0));
    allow(&mut core);
    let mut pc = Pc::default();
    for number in 1..=count {
        let path = format!(r"C:\Users\user\AppData\Local\Temp\{number}.exe");
        let content = Sha256([number; 32]);
        let mut finding = made_up(vec![Action::Quarantine {
            path: WinPath::new(path.clone()),
            sha256: content,
        }]);
        finding.id = u64::from(number);
        finding.files[0].path = WinPath::new(path.clone());
        finding.files[0].sha256 = Some(content);
        finding.clues[0].detail = Some(path.clone());
        core.accept(finding, at(1), &mut Vec::new());
        pc.things.files.insert(path, content);
        let now = at(i64::from(number) + 1);
        let id = u64::from(number);
        ran(run_some(&mut core, &mut pc, now, id, vec![0]).0);
    }
    assert_eq!(pc.things.containers.len(), usize::from(count));
    (core, pc)
}

#[test]
fn history_and_quarantine_are_listed_in_pages_latest_first() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = quarantined(dir.path(), 5);
    let (mut runs, mut files) = (Vec::new(), Vec::new());
    let limit = PageLimit::new(2).unwrap();
    let mut cursor = None;
    loop {
        let request = Request::History { cursor, limit };
        let Response::History(page) = ask(&mut core, &mut pc, at(9), request).0 else {
            panic!()
        };
        assert!(page.items.len() <= 2);
        runs.extend(page.items.iter().map(|run| run.finding));
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    loop {
        let request = Request::QuarantineList { cursor, limit };
        let Response::QuarantineList(page) = ask(&mut core, &mut pc, at(9), request).0 else {
            panic!()
        };
        assert!(page.items.len() <= 2);
        files.extend(page.items);
        cursor = files.last().map(|file: &QuarantinedItem| file.item);
        if page.next.is_none() {
            break;
        }
    }
    assert_eq!(runs, [5, 4, 3, 2, 1]);
    let found: Vec<u64> = files.iter().map(|file| file.finding).collect();
    assert_eq!(found, runs);
    let last = &files[0];
    assert_eq!((last.at, last.sha256), (at(6), Sha256([5; 32])));
    assert!(last.path.text.ends_with("5.exe"));
    assert_eq!(last.size, 105);
    for cursor in [0, u64::MAX] {
        let cursor = Some(cursor);
        for request in [
            Request::History { cursor, limit },
            Request::QuarantineList { cursor, limit },
        ] {
            let (response, _) = ask(&mut core, &mut pc, at(9), request);
            assert!(!matches!(response, Response::Error(_)));
        }
    }
}

#[test]
fn a_damaged_step_does_not_hide_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = quarantined(dir.path(), 3);
    // The disk loses a line of the second run while the store is open.
    let path = dir.path().join("store-1.log");
    let mut bytes = fs::read(&path).unwrap();
    let run = history(&mut core)[1].run;
    let text = format!("{{\"run\":{run},\"step\":0");
    let place = bytes.windows(text.len()).position(|w| w == text.as_bytes());
    bytes[place.unwrap() + 2] = b'R';
    fs::write(&path, bytes).unwrap();
    let runs: Vec<u64> = history(&mut core).iter().map(|run| run.finding).collect();
    assert_eq!(runs, [3, 1]);
    assert_eq!(quarantine(&mut core, &mut pc).len(), 2);
    let (response, _) = undo(&mut core, &mut pc, run, vec![0]);
    assert_eq!(response, Response::Error(ErrorCode::NotFound));
}

#[test]
fn a_file_is_listed_while_it_is_there_even_if_its_size_is_not_known() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = quarantined(dir.path(), 3);
    let sizes = |core: &mut Core, pc: &mut Pc| -> Vec<u64> {
        let files = quarantine(core, pc);
        files.iter().map(|file| file.size).collect()
    };
    pc.no_sizes = true;
    // A size that was read once is still true.
    assert_eq!(sizes(&mut core, &mut pc), [103, 102, 101]);
    tick(&mut core, &mut pc, at(10));
    assert_eq!(sizes(&mut core, &mut pc), [103, 102, 101]);
    assert!(core.close(at(11)));

    // Neither before the PC was asked, nor after it refused to say.
    let mut core = open(dir.path(), at(12));
    assert_eq!(sizes(&mut core, &mut pc), [0, 0, 0]);
    tick(&mut core, &mut pc, at(13));
    assert_eq!(sizes(&mut core, &mut pc), [0, 0, 0]);
    let files = quarantine(&mut core, &mut pc);
    // Somebody removed a container: a second after a list, nobody is told of it any more.
    pc.things.containers.pop_first();
    tick(&mut core, &mut pc, at(14));
    assert_eq!(quarantine(&mut core, &mut pc), files[..2]);
    pc.no_sizes = false;
    tick(&mut core, &mut pc, at(15));
    assert_eq!(sizes(&mut core, &mut pc), [103, 102]);
}

#[test]
fn a_quarantined_file_is_restored_or_deleted_once() {
    use tripwarden_protocol::Failure;
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = quarantined(dir.path(), 3);
    let items: Vec<u64> = quarantine(&mut core, &mut pc)
        .iter()
        .map(|file| file.item)
        .collect();

    let restore = Request::RestoreQuarantined { item: items[0] };
    let (response, outputs) = ask(&mut core, &mut pc, at(20), restore.clone());
    assert_eq!(undone(response), [(0, None)]);
    assert_eq!(news(&outputs)[0].state, State::Open);
    assert_eq!(pc.things.files.len(), 1);

    let delete = Request::DeleteQuarantined { item: items[1] };
    pc.failing
        .insert("discard", tripwarden_actions::Failure::NotAllowed);
    let (response, _) = ask(&mut core, &mut pc, at(21), delete.clone());
    assert_eq!(response, Response::Error(ErrorCode::Internal));
    assert_eq!(quarantine(&mut core, &mut pc).len(), 2);
    let run = history(&mut core)[1].run;
    let recorded = core.archive.store().unwrap().step(run, 0).unwrap();
    let failure = tripwarden_store::Failure::NotAllowed;
    let failed = tripwarden_store::StepEvent::UndoFinished(Err(failure));
    assert_eq!(recorded.last().unwrap().event, failed);
    pc.failing.clear();
    let (response, outputs) = ask(&mut core, &mut pc, at(22), delete.clone());
    assert_eq!(response, Response::Done);
    // The file is gone for good: there is nothing to look at again.
    assert!(news(&outputs).is_empty());
    assert_eq!(state(&mut core, 2), State::Resolved);
    assert_eq!(pc.things.containers.len(), 1);

    let calls = pc.calls;
    let unknown = [0, 1, u64::MAX].map(|item| Request::DeleteQuarantined { item });
    for request in [restore, delete].into_iter().chain(unknown) {
        let (response, _) = ask(&mut core, &mut pc, at(23), request);
        assert_eq!(response, Response::Error(ErrorCode::NotFound));
    }
    let past = history(&mut core);
    let step = &past[1].steps[0];
    assert_eq!(
        (step.outcome, step.can_undo, step.undone),
        (DONE, false, false)
    );
    let (response, _) = undo(&mut core, &mut pc, past[1].run, vec![0]);
    assert_eq!(undone(response), [(0, Some(Failure::AlreadyGone))]);
    assert_eq!(pc.calls, calls);

    // The numbers mean the same after a restart.
    assert!(core.close(at(24)));
    let mut core = open(dir.path(), at(25));
    let left = quarantine(&mut core, &mut pc);
    assert_eq!((left.len(), left[0].item), (1, items[2]));
    let request = Request::RestoreQuarantined { item: items[2] };
    let (response, _) = ask(&mut core, &mut pc, at(26), request);
    assert_eq!(undone(response), [(0, None)]);
    assert_eq!(quarantine(&mut core, &mut pc), []);
}

// --- Interruptions and failures -----------------------------------------------------------------

/// Whether every change of the PC is known to the history.
fn is_accounted_for(core: &mut Core, before: &Things, things: &Things) -> bool {
    let steps: Vec<_> = history(core)
        .into_iter()
        .flat_map(|run| run.steps)
        .collect();
    let known = |wanted: fn(&Action) -> bool| {
        steps
            .iter()
            .any(|step| wanted(&step.action) && matches!(step.outcome, None | Some(Outcome::Done)))
    };
    (before.processes == things.processes || known(|a| matches!(a, Action::TerminateProcess(_))))
        && (before.files == things.files || known(|a| matches!(a, Action::Quarantine { .. })))
        && (before.autostarts == things.autostarts
            || known(|a| matches!(a, Action::RemoveAutostart(_))))
        && (before.exclusions == things.exclusions
            || known(|a| matches!(a, Action::RemoveExclusion { .. })))
}

/// Everything that can be undone, in every run.
fn undo_all(core: &mut Core, pc: &mut Pc) {
    for run in history(core) {
        let steps: Vec<u32> = (0u32..)
            .zip(&run.steps)
            .filter(|(_, step)| step.can_undo)
            .map(|(place, _)| place)
            .collect();
        if !steps.is_empty() {
            let (response, _) = undo(core, pc, run.run, steps);
            assert!(undone(response).iter().all(|(_, failed)| failed.is_none()));
        }
    }
}

#[test]
fn a_restart_at_any_point_repeats_nothing_and_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let before = pc.things.clone();
    let untouched = |things: &Things| Things {
        processes: things.processes.clone(),
        ..before.clone()
    };
    pc.watched = Some(dir.path().to_owned());
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
    let running = pc.moments.len();
    let (response, _) = undo(&mut core, &mut pc, run, vec![1, 2, 3]);
    assert_eq!(undone(response).len(), 3);
    pc.moment();
    // Three moments for each step run, two for each step undone.
    assert_eq!((running, pc.moments.len()), (12, 19));

    let mut half_done = 0;
    for (number, moment) in pc.moments.into_iter().enumerate() {
        let mut core = open(moment.dir.path(), at(20));
        let mut pc = Pc::restarted(moment.things.clone());
        for seconds in 20..40 {
            tick(&mut core, &mut pc, at(seconds));
        }
        assert_eq!((pc.calls, &pc.things), (0, &moment.things), "{number}");
        assert!(
            is_accounted_for(&mut core, &before, &moment.things),
            "{number}"
        );
        let past = history(&mut core);
        let interrupted = past.iter().flat_map(outcomes).filter(Option::is_none);
        half_done += interrupted.count();
        // A file that is in quarantine is always listed, once.
        let listed = quarantine(&mut core, &mut pc).len();
        assert_eq!(listed, moment.things.containers.len(), "{number}");
        undo_all(&mut core, &mut pc);
        assert_eq!(pc.things, untouched(&moment.things), "{number}");
        assert_eq!(state(&mut core, 1), State::Open, "{number}");
        // And everything can be run from there.
        allow(&mut core);
        ran(run_all(&mut core, &mut pc, at(60)).0);
        assert_eq!(state(&mut core, 1), State::Resolved, "{number}");
    }
    // Before and after each of the four changes.
    assert_eq!(half_done, 8);
}

#[test]
fn a_restart_while_deleting_leaves_the_file_listed_or_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = quarantined(dir.path(), 2);
    let item = quarantine(&mut core, &mut pc)[0].item;
    pc.watched = Some(dir.path().to_owned());
    let request = Request::DeleteQuarantined { item };
    let (response, _) = ask(&mut core, &mut pc, at(20), request.clone());
    assert_eq!(response, Response::Done);
    pc.moment();
    assert_eq!(pc.moments.len(), 3);
    for (number, moment) in pc.moments.into_iter().enumerate() {
        let mut core = open(moment.dir.path(), at(30));
        let mut pc = Pc::restarted(moment.things);
        tick(&mut core, &mut pc, at(30));
        let listed = quarantine(&mut core, &mut pc);
        let there = pc.things.containers.len();
        assert_eq!(listed.len(), there, "{number}");
        assert_eq!(there, if number == 0 { 2 } else { 1 });
        let (response, _) = ask(&mut core, &mut pc, at(31), request.clone());
        // Interrupted before it was recorded, it can be asked again.
        let expected = match number {
            0 | 1 => Response::Done,
            _ => Response::Error(ErrorCode::NotFound),
        };
        assert_eq!(response, expected, "{number}");
        assert_eq!(quarantine(&mut core, &mut pc).len(), 1);
    }
}

/// Makes the disk big enough again and lets the core notice.
fn repair(core: &mut Core, pc: &mut Pc, seconds: &mut i64) {
    core.archive.fault.room = None;
    *seconds += 20;
    tick(core, pc, at(*seconds));
    assert!(!core.archive.is_failing());
}

#[test]
fn a_disk_full_at_any_write_of_a_run_and_of_its_undo_leaves_nothing_untold() {
    let (mut refused, mut partial) = (0, 0);
    for room in 0..24 {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let before = pc.things.clone();
        let mut seconds = 10;
        core.archive.fault.room = Some(room);
        let (response, _) = run_all(&mut core, &mut pc, at(seconds));
        match response {
            Response::Error(code) => {
                assert_eq!(code, ErrorCode::StorageFull);
                assert_eq!((pc.calls, &pc.things), (0, &before), "room {room}");
                assert_eq!(history(&mut core), []);
                refused += 1;
            }
            other => {
                let run = ran(other);
                assert_eq!(run.steps.len(), 4);
                assert!(is_accounted_for(&mut core, &before, &pc.things), "{room}");
                let past = &history(&mut core)[0];
                // Positions mean the same in the answer and in the history.
                assert_eq!(run.steps[..past.steps.len()], past.steps, "room {room}");
                assert!(
                    outcomes(&run)[past.steps.len()..]
                        .iter()
                        .all(|o| *o == REFUSED)
                );
                let all_done = outcomes(&run).iter().all(|outcome| *outcome == DONE);
                partial += u32::from(!all_done);
                if !all_done {
                    assert_eq!(state(&mut core, 1), State::Open, "room {room}");
                }
            }
        }
        repair(&mut core, &mut pc, &mut seconds);

        core.archive.fault.room = Some(room);
        for run in history(&mut core) {
            let things = pc.things.clone();
            let steps = (0u32..).zip(&run.steps).filter(|(_, step)| step.can_undo);
            let steps: Vec<u32> = steps.map(|(place, _)| place).collect();
            if steps.is_empty() {
                continue;
            }
            let (response, _) = undo(&mut core, &mut pc, run.run, steps);
            // An error if and only if nothing was changed.
            assert_eq!(
                response == Response::Error(ErrorCode::StorageFull),
                pc.things == things,
                "room {room}"
            );
        }
        repair(&mut core, &mut pc, &mut seconds);
        undo_all(&mut core, &mut pc);
        let restored = Things {
            processes: pc.things.processes.clone(),
            ..before
        };
        assert_eq!(pc.things, restored, "room {room}");
        ran(run_all(&mut core, &mut pc, at(100)).0);
        assert_eq!(state(&mut core, 1), State::Resolved, "room {room}");
        assert!(core.close(at(101)));
    }
    // A number for the run, then two writes for each step.
    assert_eq!((refused, partial), (2, 7));
}

#[test]
fn a_file_is_not_deleted_when_that_cannot_be_recorded() {
    for room in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = quarantined(dir.path(), 1);
        let item = quarantine(&mut core, &mut pc)[0].item;
        core.archive.fault.room = Some(room);
        let request = Request::DeleteQuarantined { item };
        let (response, _) = ask(&mut core, &mut pc, at(20), request.clone());
        if room == 0 {
            assert_eq!(response, Response::Error(ErrorCode::StorageFull));
            assert_eq!(pc.things.containers.len(), 1);
        } else {
            assert_eq!(response, Response::Done);
        }
        let mut seconds = 21;
        repair(&mut core, &mut pc, &mut seconds);
        ask(&mut core, &mut pc, at(50), request);
        assert_eq!(quarantine(&mut core, &mut pc), [], "room {room}");
        assert_eq!(pc.things.containers.len(), 0);
        assert!(!history(&mut core)[0].steps[0].can_undo, "room {room}");
    }
}

#[test]
fn a_finding_that_is_not_saved_has_no_action_run() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    core.archive.fault.room = Some(0);
    let mut pc = infect(&mut core, at(1));
    // There is room again, but the finding is not saved yet.
    core.archive.fault.room = None;
    let (response, _) = run_all(&mut core, &mut pc, at(2));
    assert_eq!(response, Response::Error(ErrorCode::StorageFull));
    assert_eq!(pc.calls, 0);
    core.tick(at(20));
    ran(run_all(&mut core, &mut pc, at(21)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
}

// --- Time ---------------------------------------------------------------------------------------

#[test]
fn a_clock_moved_back_or_ahead_does_not_change_what_happens() {
    for jump in [-DAY, 31 * DAY] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let moved = |seconds: i64| Timestamp(at(seconds).0 + jump);
        // Nothing is told again only because of the time.
        assert_eq!(notified(&core.tick(moved(3))), []);
        ran(run_all(&mut core, &mut pc, moved(4)).0);
        assert_eq!(state(&mut core, 1), State::Resolved, "{jump}");
        let ended = Event {
            at: moved(5),
            kind: EventKind::ProcessEnded {
                process: process(10),
            },
        };
        let outputs = core.observe(&ended, moved(5));
        assert_eq!(notified(&outputs), [], "{jump}");
        assert_eq!(state(&mut core, 1), State::Resolved, "{jump}");
        // What is new is told, within a minute.
        let mut told = Vec::new();
        for (seconds, name) in [(6, "one"), (7, "two")] {
            let kind = autostart(Change::Added, name);
            told.extend(notified(&see(&mut core, moved(seconds), kind)));
        }
        for seconds in 8..70 {
            told.extend(notified(&core.tick(moved(seconds))));
        }
        assert!(!told.is_empty(), "{jump}");
        let run = history(&mut core)[0].run;
        let (response, _) = undo(&mut core, &mut pc, run, vec![1, 2, 3]);
        assert_eq!(undone(response).len(), 3);
        assert!(core.close(moved(71)));
        let mut core = open(dir.path(), moved(72));
        assert_eq!(history(&mut core).len(), 1, "{jump}");
    }
}
