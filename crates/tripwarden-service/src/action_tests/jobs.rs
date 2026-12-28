//! What happens between the moment a job is handed out and the moment its result comes, if it
//! does.

use std::sync::mpsc;
use std::thread;

use tripwarden_protocol::IgnoreTarget;

use super::*;
use crate::{Job, JobResult};

/// The number of jobs that running, and then undoing, everything on an infected PC takes.
const RUN_JOBS: usize = 8;
const UNDO_JOBS: usize = 3;

fn job_in(outputs: &[Output]) -> Option<Job> {
    let mut jobs = outputs.iter().filter_map(|output| match output {
        Output::Job(job) => Some(job.clone()),
        _ => None,
    });
    let job = jobs.next();
    assert_eq!(jobs.next(), None, "one at a time");
    job
}

fn answers_in(outputs: &[Output]) -> Vec<(u64, Response)> {
    let answers = outputs.iter().filter_map(|output| match output {
        Output::Answer { request, response } => Some((*request, response.clone())),
        _ => None,
    });
    answers.collect()
}

/// Asks for something that takes jobs. Returns the number of the request and the first of them.
fn begin(core: &mut Core, now: Timestamp, request: &Request) -> (u64, Job) {
    let (reply, outputs) = core.handle(request, Caller::Administrator, now);
    let Reply::Later(number) = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(answers_in(&outputs), []);
    (number, job_in(&outputs).unwrap())
}

fn everything(core: &Core) -> Request {
    let (revision, finding) = finding(core, 1);
    Request::RunActions {
        finding: 1,
        revision,
        actions: (0..u32::try_from(finding.actions.len()).unwrap()).collect(),
    }
}

/// Runs jobs until `count` have given their result, and returns the next one.
fn advance(core: &mut Core, pc: &mut Pc, now: Timestamp, mut job: Job, count: usize) -> Job {
    for _ in 0..count {
        let outputs = core.job_done(job.run(pc), now);
        assert_eq!(answers_in(&outputs), []);
        job = job_in(&outputs).unwrap();
    }
    job
}

/// Runs jobs until the answer comes; the outputs after `job` was handed out are returned too.
fn finish(core: &mut Core, pc: &mut Pc, now: Timestamp, job: &Job) -> (Response, Vec<Output>) {
    let outputs = core.job_done(job.run(pc), now);
    let (mut answers, mut others) = act(core, pc, now, outputs);
    assert_eq!(answers.len(), 1);
    others.retain(|output| !matches!(output, Output::Job(_)));
    (answers.remove(0).1, others)
}

fn code(core: &mut Core, now: Timestamp, request: &Request) -> Option<ErrorCode> {
    let (reply, outputs) = core.handle(request, Caller::Administrator, now);
    assert_eq!(job_in(&outputs), None, "{request:?}");
    match reply {
        Reply::Now(Response::Error(code)) => Some(code),
        Reply::Now(_) => None,
        Reply::Later(_) => panic!("{request:?}"),
    }
}

/// The program of the finding adds another autostart entry.
fn one_more_entry(core: &mut Core, pc: &mut Pc, now: Timestamp, name: &str) {
    let mut kind = autostart(Change::Added, name);
    if let EventKind::Autostart {
        suspects, entry, ..
    } = &mut kind
    {
        suspects.push(process(10));
        pc.things.autostarts.push(entry.clone());
    }
    let count = finding(core, 1).1.actions.len();
    see(core, now, kind);
    assert_eq!(finding(core, 1).1.actions.len(), count + 1);
}

// --- What goes on -------------------------------------------------------------------------------

#[test]
fn everything_else_goes_on_while_an_action_is_under_way() {
    let limit = PageLimit::new(100).unwrap();
    for done in 0..RUN_JOBS {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let outputs = see(&mut core, at(3), autostart(Change::Added, "Other"));
        let other = news(&outputs)[0].id;
        let request = everything(&core);
        let (number, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        assert_eq!(job.finding(), 1);

        // One at a time, and nothing is decided about this finding meanwhile.
        let revision = finding(&core, 1).0;
        for request in [
            request.clone(),
            Request::RunActions {
                finding: other,
                revision: finding(&core, other).0,
                actions: vec![0],
            },
            Request::Undo {
                run: 1,
                steps: vec![0],
            },
            Request::RestoreQuarantined { item: 1 },
            Request::DeleteQuarantined { item: 1 },
            Request::Dismiss {
                finding: 1,
                revision,
            },
            Request::AddIgnored {
                finding: 1,
                revision,
                clue: 0,
                target: IgnoreTarget::Item,
            },
        ] {
            let refused = code(&mut core, at(11), &request);
            assert_eq!(refused, Some(ErrorCode::ActionRunning), "{request:?}");
            // Who may not ask is not told either.
            let (reply, _) = core.handle(&request, Caller::User, at(11));
            let refused = Reply::Now(Response::Error(ErrorCode::NotAuthorized));
            assert_eq!(reply, refused, "{request:?}");
        }

        // The rest is as always.
        let cursor = None;
        for request in [
            Request::Status,
            Request::SetAside,
            Request::Findings { cursor, limit },
            Request::Finding { id: 1 },
            Request::History { cursor, limit },
            Request::QuarantineList { cursor, limit },
            Request::IgnoredItems { cursor, limit },
            Request::Subscribe,
            Request::StartCheck,
            Request::StopCheck,
            Request::ChangeSetting(Setting::HashLists(true)),
            Request::Dismiss {
                finding: other,
                revision: finding(&core, other).0,
            },
        ] {
            assert_eq!(code(&mut core, at(12), &request), None, "{request:?}");
        }
        let outputs = see(&mut core, at(100), autostart(Change::Added, "New"));
        assert_eq!(notified(&outputs).len(), 1);
        assert_eq!(job_in(&outputs), None);
        assert_eq!(job_in(&core.tick(at(101))), None);

        let last = advance(&mut core, &mut pc, at(102), job, RUN_JOBS - 1 - done);
        let outputs = core.job_done(last.run(&mut pc), at(102));
        let [(answered, response)] = &answers_in(&outputs)[..] else {
            panic!("{outputs:?}");
        };
        assert_eq!(*answered, number);
        assert_eq!(outcomes(&ran(response.clone())), [DONE; 4], "{done}");
        assert_eq!(state(&mut core, 1), State::Resolved, "{done}");
        // And others may ask again.
        let measure = job_in(&outputs).unwrap();
        assert_eq!(core.job_done(measure.run(&mut pc), at(103)), []);
        assert_eq!(quarantine(&mut core, &mut pc).len(), 1);
    }
}

#[test]
fn a_file_is_listed_in_quarantine_only_once_it_is_there() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let request = everything(&core);
    let (_, mut job) = begin(&mut core, at(10), &request);
    for done in 1..RUN_JOBS {
        job = advance(&mut core, &mut pc, at(10), job, 1);
        // The second step moves the file, with the third and the fourth job.
        let listed = quarantine(&mut core, &mut Pc::default()).len();
        assert_eq!(listed, usize::from(done >= 4), "{done}");
    }
}

#[test]
fn an_action_asked_for_while_sizes_are_read_is_next() {
    let dir = tempfile::tempdir().unwrap();
    let (core, mut pc) = quarantined(dir.path(), 3);
    assert!(core.close(at(10)));
    for lost in [false, true] {
        let mut core = open(dir.path(), at(11));
        let measure = job_in(&core.tick(at(12))).unwrap();
        assert_eq!(measure.finding(), 0);
        let item = quarantine(&mut core, &mut pc)[0].item;
        let request = Request::RestoreQuarantined { item };
        let (reply, outputs) = core.handle(&request, Caller::Administrator, at(13));
        let Reply::Later(number) = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(job_in(&outputs), None);
        let busy = Some(ErrorCode::ActionRunning);
        assert_eq!(code(&mut core, at(13), &request), busy);
        let outputs = if lost {
            core.job_lost(measure.number(), at(14))
        } else {
            core.job_done(measure.run(&mut pc), at(14))
        };
        let restore = job_in(&outputs).unwrap();
        // Sizes are not asked for before the work has ended.
        assert_eq!(job_in(&core.tick(at(15))), None);
        let outputs = core.job_done(restore.run(&mut pc), at(16));
        assert_eq!(answers_in(&outputs)[0].0, number);
        act(&mut core, &mut pc, at(16), outputs);
        let left: Vec<u64> = quarantine(&mut core, &mut pc)
            .iter()
            .map(|file| file.size)
            .collect();
        assert_eq!(left, if lost { vec![101] } else { vec![102, 101] });
        core.close(at(17));
    }
}

#[test]
fn a_list_costs_the_pc_a_limited_time_every_second() {
    let dir = tempfile::tempdir().unwrap();
    let (core, mut pc) = quarantined(dir.path(), 250);
    drop(core);
    let mut core = open(dir.path(), at(1_000));
    for seconds in 0..10 {
        for _ in 0..5 {
            quarantine(&mut core, &mut Pc::default());
        }
        let Some(job) = job_in(&core.tick(at(1_001 + seconds))) else {
            panic!("the list asks for the sizes again");
        };
        let tripwarden_actions::Job::Measure(files) = job.what() else {
            panic!("{job:?}");
        };
        assert!(files.len() <= 100);
        let outputs = core.job_done(job.run(&mut pc), at(1_001 + seconds));
        assert_eq!(outputs, []);
    }
    // Nobody asks: nothing is read any more.
    for seconds in 20..30 {
        tick(&mut core, &mut pc, at(1_000 + seconds));
    }
    assert_eq!(core.tick(at(1_031)), []);
    assert_eq!(quarantine(&mut core, &mut pc)[99].size, 100 + 151);
}

// --- What changes meanwhile ---------------------------------------------------------------------

#[test]
fn what_is_found_while_the_actions_run_keeps_the_finding_open() {
    // After the last job is handed out there is still time for something to happen.
    for done in 0..RUN_JOBS {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        one_more_entry(&mut core, &mut pc, at(20), "Second");
        let (response, outputs) = finish(&mut core, &mut pc, at(30), &job);
        // Only what was asked for is done.
        assert_eq!(outcomes(&ran(response)), [DONE; 4]);
        assert_eq!(news(&outputs).len(), 0, "{done}");
        assert_eq!(state(&mut core, 1), State::Open, "{done}");
        assert_eq!(pc.things.autostarts.len(), 1);
        ran(run_all(&mut core, &mut pc, at(40)).0);
        assert_eq!(state(&mut core, 1), State::Resolved, "{done}");
        assert!(pc.things.autostarts.is_empty());
    }
}

/// The entry that the sixth job removes is there again: nothing is proposed that was not before.
fn entry_is_back(core: &mut Core, pc: &mut Pc, now: Timestamp) {
    let proposed = finding(core, 1).1.actions;
    let mut kind = autostart(Change::Added, "Demo");
    if let EventKind::Autostart {
        suspects, entry, ..
    } = &mut kind
    {
        suspects.push(process(10));
        pc.things.autostarts.push(entry.clone());
    }
    see(core, now, autostart(Change::Removed, "Demo"));
    see(core, now, kind);
    assert_eq!(finding(core, 1).1.actions, proposed);
}

#[test]
fn what_was_done_before_a_clue_that_came_meanwhile_does_not_count() {
    // The clock may go back meanwhile: it says nothing.
    for (seconds, done) in [(20, 5), (20, 6), (20, 7), (5, 5), (5, 6), (5, 7)] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        // The entry comes back before the core hears that it was removed, or later.
        let result = job.run(&mut pc);
        assert!(pc.things.autostarts.is_empty());
        entry_is_back(&mut core, &mut pc, at(seconds));
        let outputs = core.job_done(result, at(30));
        let (answers, _) = act(&mut core, &mut pc, at(30), outputs);
        assert_eq!(outcomes(&ran(answers[0].1.clone())), [DONE; 4]);
        assert_eq!(state(&mut core, 1), State::Open, "{seconds} {done}");
        assert_eq!(pc.things.autostarts.len(), 1);
        ran(run_all(&mut core, &mut pc, at(40)).0);
        assert_eq!(state(&mut core, 1), State::Resolved, "{seconds} {done}");
        assert!(pc.things.autostarts.is_empty());
    }
}

#[test]
fn what_comes_back_before_the_result_is_heard_keeps_the_finding_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    let added = autostart(Change::Added, "Demo");
    see(&mut core, at(1), added.clone());
    let EventKind::Autostart { entry, .. } = &added else {
        unreachable!()
    };
    let mut pc = Pc::default();
    pc.things.autostarts.push(entry.clone());
    let request = everything(&core);
    let (_, job) = begin(&mut core, at(10), &request);
    let job = advance(&mut core, &mut pc, at(10), job, 1);
    let result = job.run(&mut pc);
    see(&mut core, at(11), autostart(Change::Removed, "Demo"));
    see(&mut core, at(12), added);
    let outputs = core.job_done(result, at(13));
    assert_eq!(answers_in(&outputs).len(), 1);
    assert_eq!(state(&mut core, 1), State::Open);
}

#[test]
fn the_effects_of_the_actions_seen_while_they_run_are_not_news() {
    for done in 0..RUN_JOBS {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        for kind in [
            EventKind::ProcessEnded {
                process: process(10),
            },
            // A check reads again what is there.
            autostart(Change::Present, "Demo"),
            autostart(Change::Removed, "Demo"),
            exclusion(Change::Removed, r"C:\"),
        ] {
            see(&mut core, at(20), kind);
        }
        finish(&mut core, &mut pc, at(30), &job);
        assert_eq!(state(&mut core, 1), State::Resolved, "{done}");
    }
}

#[test]
fn a_finding_that_became_part_of_another_meanwhile_stays_so() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let request = everything(&core);
    let (_, job) = begin(&mut core, at(10), &request);
    let mut other = made_up(vec![quarantine_of(FILE)]);
    other.id = 2;
    other.supersedes = vec![1];
    core.accept(other, at(11), &mut Vec::new());
    let (response, _) = finish(&mut core, &mut pc, at(12), &job);
    assert_eq!(outcomes(&ran(response)), [DONE; 4]);
    assert_eq!(state(&mut core, 1), State::Superseded);
    // All that the new one proposes is what the run has done.
    assert_eq!(state(&mut core, 2), State::Resolved);
}

#[test]
fn a_finding_that_memory_had_no_room_for_is_resolved_like_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    // A full disk, and too many other changes to keep.
    core.archive.fault.room = Some(0);
    see(&mut core, at(3), {
        let mut kind = autostart(Change::Added, "Second");
        if let EventKind::Autostart { suspects, .. } = &mut kind {
            suspects.push(process(10));
        }
        kind
    });
    for number in 0..=crate::archive::MAX_UNSAVED {
        see(
            &mut core,
            at(4),
            autostart(Change::Added, &number.to_string()),
        );
    }
    assert_eq!(core.findings.state(1), None);
    repair(&mut core, &mut pc, &mut 20);
    ran(run_all(&mut core, &mut pc, at(50)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
}

#[test]
fn a_store_opened_again_between_two_jobs_has_the_whole_run() {
    for done in 0..RUN_JOBS {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        core.archive.fault.sync = true;
        assert!(core.archive.sync().is_err());
        core.archive.fault.sync = false;
        assert_eq!(job_in(&core.tick(at(100))), None);
        assert!(!core.archive.is_failing());
        let run = ran(finish(&mut core, &mut pc, at(101), &job).0);
        assert_eq!(outcomes(&run), [DONE; 4], "{done}");
        assert_eq!(history(&mut core), [run]);
        assert_eq!(state(&mut core, 1), State::Resolved, "{done}");
    }
}

/// The ways in which no further step may begin.
#[derive(Debug, Clone, Copy)]
enum Halt {
    Off,
    Request,
    /// The service manager stops the service.
    Service,
}

const HALTS: [Halt; 3] = [Halt::Off, Halt::Request, Halt::Service];

fn halt(core: &mut Core, now: Timestamp, how: Halt) -> Vec<Output> {
    let request = match how {
        Halt::Off => Request::ChangeSetting(Setting::ObserveOnly(true)),
        Halt::Request => Request::StopProtection,
        Halt::Service => return core.stop(now),
    };
    let (reply, outputs) = core.handle(&request, Caller::Administrator, now);
    assert_eq!(reply, Reply::Now(Response::Done));
    outputs
}

#[test]
fn turning_the_actions_off_or_stopping_lets_only_a_change_under_way_end() {
    for how in HALTS {
        for done in 0..RUN_JOBS {
            let dir = tempfile::tempdir().unwrap();
            let (mut core, mut pc) = infected(dir.path());
            let run = everything(&core);
            let (_, job) = begin(&mut core, at(10), &run);
            let job = advance(&mut core, &mut pc, at(10), job, done);
            assert_eq!(job_in(&halt(&mut core, at(11), how)), None);
            let run = ran(finish(&mut core, &mut pc, at(12), &job).0);
            // A change that was handed out ends. After a mere preparation nothing is changed,
            // and its step is recorded as refused.
            let changed = done.div_ceil(2);
            let recorded = done / 2 + 1;
            let name = format!("{how:?} {done}");
            assert_eq!(outcomes(&run)[..changed], [DONE; 4][..changed], "{name}");
            assert_eq!(outcomes(&run)[changed..], [REFUSED; 4][changed..], "{name}");
            assert_eq!(pc.calls, u32::try_from(changed).unwrap(), "{name}");
            assert_eq!(history(&mut core)[0].steps, run.steps[..recorded]);
            assert!(run.steps[changed..].iter().all(|step| !step.can_undo));
            let expected = if changed == 4 {
                State::Resolved
            } else {
                State::Open
            };
            assert_eq!(state(&mut core, 1), expected, "{name}");
        }
    }
}

#[test]
fn a_step_that_waited_behind_a_measurement_is_refused_when_nothing_may_begin() {
    for how in HALTS {
        let dir = tempfile::tempdir().unwrap();
        let (core, mut pc) = quarantined(dir.path(), 1);
        assert!(core.close(at(10)));
        let mut core = open(dir.path(), at(11));
        let id = news(&see(&mut core, at(11), autostart(Change::Added, "Demo")))[0].id;
        let measure = job_in(&core.tick(at(12))).unwrap();
        let request = Request::RunActions {
            finding: id,
            revision: finding(&core, id).0,
            actions: vec![0],
        };
        let (reply, outputs) = core.handle(&request, Caller::Administrator, at(13));
        let Reply::Later(number) = reply else {
            panic!("{reply:?}");
        };
        assert_eq!(job_in(&outputs), None);

        // Answered at once: it does not wait for the measurement.
        let outputs = halt(&mut core, at(14), how);
        assert_eq!(job_in(&outputs), None, "{how:?}");
        let [(answered, response)] = &answers_in(&outputs)[..] else {
            panic!("{how:?}: {outputs:?}");
        };
        assert_eq!(*answered, number);
        let run = ran(response.clone());
        assert_eq!(outcomes(&run), [REFUSED], "{how:?}");
        assert_eq!(history(&mut core)[0].steps, run.steps);
        assert_eq!(state(&mut core, id), State::Open);
        assert_eq!(job_in(&core.job_done(measure.run(&mut pc), at(15))), None);
    }
}

#[test]
fn an_undo_that_waited_behind_a_measurement_is_refused_by_a_stop() {
    for delete in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (core, mut pc) = quarantined(dir.path(), 2);
        assert!(core.close(at(10)));
        let mut core = open(dir.path(), at(11));
        let measure = job_in(&core.tick(at(12))).unwrap();
        let item = quarantine(&mut core, &mut pc)[0].item;
        let request = if delete {
            Request::DeleteQuarantined { item }
        } else {
            Request::RestoreQuarantined { item }
        };
        let (reply, _) = core.handle(&request, Caller::Administrator, at(13));
        assert!(matches!(reply, Reply::Later(_)), "{reply:?}");

        let outputs = core.stop(at(14));
        assert_eq!(job_in(&outputs), None);
        assert_eq!(answers_in(&outputs).len(), 1, "{delete}");
        assert_eq!(job_in(&core.job_done(measure.run(&mut pc), at(15))), None);
        assert_eq!(pc.things.containers.len(), 2);
        assert_eq!(quarantine(&mut core, &mut pc).len(), 2);
    }
}

#[test]
fn once_stopping_no_size_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let (core, _) = quarantined(dir.path(), 1);
    assert!(core.close(at(10)));
    let mut core = open(dir.path(), at(11));
    core.stop(at(12));
    assert_eq!(job_in(&core.tick(at(13))), None);
    assert!(!core.status().protecting);
}

// --- Jobs without a result ----------------------------------------------------------------------

#[test]
fn a_lost_job_leaves_its_step_unknown_and_the_core_free() {
    for (done, happened) in (0..RUN_JOBS).flat_map(|done| [(done, false), (done, true)]) {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let before = pc.things.clone();
        let request = everything(&core);
        let (number, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        let late: Option<JobResult> = happened.then(|| job.run(&mut pc));
        assert_eq!(core.job_lost(job.number() + 1, at(20)), []);
        let outputs = core.job_lost(job.number(), at(20));
        let [(answered, response)] = &answers_in(&outputs)[..] else {
            panic!("{outputs:?}");
        };
        assert_eq!(*answered, number);
        let run = ran(response.clone());
        let step = done / 2;
        assert_eq!(outcomes(&run)[..step], [DONE; 4][..step]);
        assert_eq!(outcomes(&run)[step + 1..], [REFUSED; 4][step + 1..]);
        // Only a change may have happened or not; the first step cannot be undone.
        let timeout = Outcome::Failed(tripwarden_protocol::Failure::Other(258));
        let expected = if done % 2 == 1 { None } else { Some(timeout) };
        assert_eq!(run.steps[step].outcome, expected, "{done}");
        assert_eq!(run.steps[step].can_undo, done % 2 == 1 && step > 0);
        assert_eq!(state(&mut core, 1), State::Open);
        let past = history(&mut core);
        assert_eq!(past[0].steps, run.steps[..=step]);

        // The result comes after all: what was said stays, and can be undone.
        if let Some(measure) = job_in(&outputs) {
            core.job_done(measure.run(&mut pc), at(21));
        }
        if let Some(late) = late {
            assert_eq!(core.job_done(late, at(21)), []);
        }
        assert_eq!(core.job_lost(job.number(), at(21)), []);
        assert_eq!(history(&mut core), past);
        let things = pc.things.clone();
        assert!(is_accounted_for(&mut core, &before, &things));
        let listed = quarantine(&mut core, &mut pc).len();
        assert_eq!(listed, pc.things.containers.len(), "{done} {happened}");
        undo_all(&mut core, &mut pc);
        let restored = Things {
            processes: pc.things.processes.clone(),
            ..before
        };
        assert_eq!(pc.things, restored, "{done} {happened}");
        ran(run_all(&mut core, &mut pc, at(60)).0);
        assert_eq!(state(&mut core, 1), State::Resolved);
    }
}

#[test]
fn a_result_is_never_taken_for_that_of_another_job() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let request = everything(&core);
    let (_, job) = begin(&mut core, at(10), &request);
    let lost = advance(&mut core, &mut pc, at(10), job, 1);
    // It closes the process, too late to be heard.
    let late = lost.run(&mut pc);
    core.job_lost(lost.number(), at(11));

    let request = everything(&core);
    let (_, first) = begin(&mut core, at(12), &request);
    let second = advance(&mut core, &mut pc, at(12), first.clone(), 1);
    let recorded = history(&mut core);
    let twice = first.run(&mut pc);
    for result in [late, twice] {
        assert_eq!(core.job_done(result, at(13)), []);
        assert_eq!(history(&mut core), recorded);
        assert_eq!(job_in(&core.tick(at(14))), None, "still waiting");
    }
    let (response, _) = finish(&mut core, &mut pc, at(15), &second);
    let gone = Some(Outcome::AlreadyGone);
    assert_eq!(outcomes(&ran(response)), [gone, DONE, DONE, DONE]);
}

#[test]
fn a_lost_undo_or_deletion_can_be_asked_for_again() {
    let unknown = Some(tripwarden_protocol::Failure::Other(258));
    let refused = Some(tripwarden_protocol::Failure::Refused);
    for happened in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let before = pc.things.clone();
        let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
        let steps = vec![1, 2, 3];
        let request = Request::Undo { run, steps };
        let (_, job) = begin(&mut core, at(20), &request);
        let job = advance(&mut core, &mut pc, at(20), job, 1);
        // Something is back already: the finding does not wait for the rest.
        assert_eq!(state(&mut core, 1), State::Open);
        if happened {
            job.run(&mut pc);
        }
        let outputs = core.job_lost(job.number(), at(21));
        let response = answers_in(&outputs).remove(0).1;
        assert_eq!(undone(response), [(1, refused), (2, unknown), (3, None)]);
        act(&mut core, &mut pc, at(21), outputs);
        undo_all(&mut core, &mut pc);
        assert_eq!(pc.things.files, before.files);
        assert_eq!(pc.things.autostarts, before.autostarts);

        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = quarantined(dir.path(), 2);
        let item = quarantine(&mut core, &mut pc)[0].item;
        let request = Request::DeleteQuarantined { item };
        let (_, job) = begin(&mut core, at(20), &request);
        if happened {
            job.run(&mut pc);
        }
        let outputs = core.job_lost(job.number(), at(21));
        let response = answers_in(&outputs).remove(0).1;
        assert_eq!(response, Response::Error(ErrorCode::Internal));
        act(&mut core, &mut pc, at(21), outputs);
        let left = pc.things.containers.len();
        assert_eq!(quarantine(&mut core, &mut pc).len(), left);
        let (response, _) = ask(&mut core, &mut pc, at(22), request);
        assert_eq!(response, Response::Done);
        assert_eq!(quarantine(&mut core, &mut pc).len(), 1);
    }
}

// --- Interruptions ------------------------------------------------------------------------------

/// Opens the store again after the core was cut off with a job in hand, and checks that nothing
/// is repeated, that everything that changed is known, and that it can be taken back.
fn recognise(dir: &Path, before: &Things, things: Things, name: &str) {
    let mut core = open(dir, at(40));
    let mut pc = Pc::restarted(things.clone());
    for seconds in 40..50 {
        tick(&mut core, &mut pc, at(seconds));
    }
    assert_eq!((pc.calls, &pc.things), (0, &things), "{name}");
    assert!(is_accounted_for(&mut core, before, &things), "{name}");
    let listed = quarantine(&mut core, &mut pc).len();
    assert_eq!(listed, things.containers.len(), "{name}");
    undo_all(&mut core, &mut pc);
    let restored = Things {
        processes: things.processes,
        ..before.clone()
    };
    assert_eq!(pc.things, restored, "{name}");
    assert_eq!(state(&mut core, 1), State::Open, "{name}");
    ran(run_all(&mut core, &mut pc, at(60)).0);
    assert_eq!(state(&mut core, 1), State::Resolved, "{name}");
}

#[test]
fn a_job_that_was_out_when_the_service_ended_is_recognised_at_the_next_start() {
    for number in 0..RUN_JOBS + UNDO_JOBS {
        for (happened, closed) in [(false, false), (false, true), (true, false), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut core, mut pc) = infected(dir.path());
            let before = pc.things.clone();
            let (request, done) = if number < RUN_JOBS {
                (everything(&core), number)
            } else {
                let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
                let steps = vec![1, 2, 3];
                (Request::Undo { run, steps }, number - RUN_JOBS)
            };
            let (_, job) = begin(&mut core, at(20), &request);
            let job = advance(&mut core, &mut pc, at(20), job, done);
            if happened {
                job.run(&mut pc);
            }
            if closed {
                assert!(core.close(at(30)));
            } else {
                drop(core);
            }
            let name = format!("{number} {happened} {closed}");
            // Whether or not the undo got that far, what it was restoring may be back.
            if number >= RUN_JOBS {
                let mut core = open(dir.path(), at(31));
                assert_eq!(state(&mut core, 1), State::Open, "{name}");
                assert!(core.close(at(32)));
            }
            recognise(dir.path(), &before, pc.things, &name);
        }
    }
}

/// A PC whose quarantine takes as long as the test wants.
struct Slow {
    pc: Pc,
    /// Told when the file has been moved, or is about to be.
    reached: mpsc::Sender<Things>,
    go_on: mpsc::Receiver<()>,
}

impl System for Slow {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        self.pc.prepare(action)
    }
    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        self.pc.terminate(process)
    }
    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        self.reached.send(self.pc.things.clone()).unwrap();
        self.go_on.recv().unwrap();
        let result = self.pc.quarantine(path, sha256);
        self.reached.send(self.pc.things.clone()).unwrap();
        self.go_on.recv().unwrap();
        result
    }
    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        self.pc.remove_autostart(entry)
    }
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        self.pc.remove_exclusion(kind, value)
    }
    fn enable_defender(&mut self) -> Result<(), Failure> {
        self.pc.enable_defender()
    }
    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure> {
        self.pc.undo(undo)
    }
    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        self.pc.held_size(undo)
    }
}

#[test]
fn on_two_threads_the_core_goes_on_and_an_interruption_is_recognised() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, pc) = infected(dir.path());
    let before = pc.things.clone();
    let (reached, moments) = mpsc::channel();
    let (go, go_on) = mpsc::channel();
    let mut slow = Slow { pc, reached, go_on };
    let (jobs, incoming) = mpsc::channel::<Job>();
    let (outgoing, results) = mpsc::channel();
    let system = thread::spawn(move || {
        for job in incoming {
            outgoing.send(job.run(&mut slow)).unwrap();
        }
        slow.pc
    });

    let request = everything(&core);
    let (number, job) = begin(&mut core, at(10), &request);
    jobs.send(job).unwrap();
    let mut answered = Vec::new();
    let mut seen = 0;
    while answered.is_empty() {
        // The thread is held in the middle of the quarantine, before and after the move.
        if let Ok(things) = moments.try_recv() {
            for _ in 0..500 {
                seen += 1;
                let kind = autostart(Change::Added, &format!("Entry{seen}"));
                assert_eq!(news(&see(&mut core, at(20), kind)).len(), 1);
                core.tick(at(20));
            }
            assert!(results.try_recv().is_err());
            assert_eq!(code(&mut core, at(21), &Request::Status), None);
            let busy = Some(ErrorCode::ActionRunning);
            assert_eq!(code(&mut core, at(21), &request), busy);
            let copy = tempfile::tempdir().unwrap();
            for file in fs::read_dir(dir.path()).unwrap() {
                let file = file.unwrap();
                fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
            }
            recognise(copy.path(), &before, things, "cut off");
            go.send(()).unwrap();
        }
        if let Ok(result) = results.try_recv() {
            let outputs = core.job_done(result, at(30));
            answered = answers_in(&outputs);
            if let Some(job) = job_in(&outputs) {
                jobs.send(job).unwrap();
            }
        }
        thread::yield_now();
    }
    assert_eq!(seen, 1_000);
    assert_eq!(answered[0].0, number);
    assert_eq!(outcomes(&ran(answered.remove(0).1)), [DONE; 4]);
    assert_eq!(state(&mut core, 1), State::Resolved);
    drop(jobs);
    let pc = system.join().unwrap();
    assert!(pc.things.files.is_empty());
    assert_eq!(pc.calls, 4);
    assert!(core.close(at(40)));
}

// --- A finding that takes the place of another while an action is under way ----------------------

/// The rules join the finding `from` into a new one, `to`, which says the same and `more`.
fn merge(core: &mut Core, from: u64, to: u64, more: &[Action]) {
    let mut joined = finding(core, from).1;
    joined.id = to;
    joined.supersedes = vec![from];
    joined.actions.extend_from_slice(more);
    // One that is dealt with already stays so.
    let expected = match state(core, from) {
        State::Resolved => State::Resolved,
        _ => State::Superseded,
    };
    core.accept(joined, at(11), &mut Vec::new());
    assert_eq!(state(core, from), expected);
}

fn decisions_on(core: &Core, id: u64) -> [Request; 2] {
    let revision = finding(core, id).0;
    [
        Request::Dismiss {
            finding: id,
            revision,
        },
        Request::AddIgnored {
            finding: id,
            revision,
            clue: 0,
            target: IgnoreTarget::Item,
        },
    ]
}

#[test]
fn a_finding_joined_to_another_while_it_is_dealt_with_is_followed() {
    // Before the first step, between two, after the last was handed out.
    for done in [0, 3, RUN_JOBS - 1] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        let job = advance(&mut core, &mut pc, at(10), job, done);
        merge(&mut core, 1, 2, &[]);
        for request in decisions_on(&core, 2) {
            let refused = code(&mut core, at(11), &request);
            assert_eq!(refused, Some(ErrorCode::ActionRunning), "{done}");
        }
        let (response, _) = finish(&mut core, &mut pc, at(12), &job);
        // The history says what the run was asked for.
        assert_eq!(ran(response).finding, 1);
        assert_eq!(history(&mut core)[0].finding, 1);
        assert_eq!(state(&mut core, 2), State::Resolved, "{done}");
        assert_eq!(state(&mut core, 1), State::Superseded);
    }
}

#[test]
fn a_finding_joined_twice_while_its_actions_run_is_followed_to_the_last() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let request = everything(&core);
    let (_, job) = begin(&mut core, at(10), &request);
    merge(&mut core, 1, 2, &[]);
    let job = advance(&mut core, &mut pc, at(10), job, 3);
    merge(&mut core, 2, 3, &[]);
    let (response, _) = finish(&mut core, &mut pc, at(12), &job);
    assert_eq!(ran(response).finding, 1);
    assert_eq!(state(&mut core, 3), State::Resolved);
}

#[test]
fn what_the_new_finding_proposes_in_addition_keeps_it_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let request = everything(&core);
    let (_, job) = begin(&mut core, at(10), &request);
    merge(&mut core, 1, 2, &[Action::EnableDefender]);
    let (response, _) = finish(&mut core, &mut pc, at(12), &job);
    assert_eq!(outcomes(&ran(response)), [DONE; 4]);
    assert_eq!(state(&mut core, 2), State::Open);
}

#[test]
fn undoing_reopens_the_finding_that_took_the_place_of_the_one_of_the_run() {
    // Joined while the run or the undo was under way, also after the service starts again.
    for (during_the_run, restarted) in [(true, false), (true, true), (false, false)] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let request = everything(&core);
        let (_, job) = begin(&mut core, at(10), &request);
        if during_the_run {
            merge(&mut core, 1, 2, &[]);
        }
        let run = ran(finish(&mut core, &mut pc, at(12), &job).0).run;
        if restarted {
            assert!(core.close(at(13)));
            core = open(dir.path(), at(14));
        }
        let request = Request::Undo {
            run,
            steps: vec![1],
        };
        let (_, job) = begin(&mut core, at(20), &request);
        if !during_the_run {
            merge(&mut core, 1, 2, &[]);
        }
        let joined = decisions_on(&core, 2);
        assert_eq!(
            code(&mut core, at(20), &joined[0]),
            Some(ErrorCode::ActionRunning)
        );
        finish(&mut core, &mut pc, at(21), &job);
        assert_eq!(
            state(&mut core, 2),
            State::Open,
            "{during_the_run} {restarted}"
        );
    }
}

// --- An undo whose outcome nobody knows ---------------------------------------------------------

/// A finding resolved by running everything, and the undo of the step at `position` begun.
fn undo_begun(dir: &Path, position: u32) -> (Core, Pc, Job) {
    let (mut core, mut pc) = infected(dir);
    let run = ran(run_all(&mut core, &mut pc, at(10)).0).run;
    assert_eq!(state(&mut core, 1), State::Resolved);
    let request = Request::Undo {
        run,
        steps: vec![position],
    };
    let (_, job) = begin(&mut core, at(20), &request);
    (core, pc, job)
}

#[test]
fn an_undo_that_may_have_happened_opens_the_finding_again() {
    for timed_out in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc, job) = undo_begun(dir.path(), 1);
        let outputs = if timed_out {
            pc.failing.insert("undo", Failure::Other(1359));
            core.job_done(job.run(&mut pc), at(21))
        } else {
            job.run(&mut pc);
            core.job_lost(job.number(), at(21))
        };
        assert_eq!(news(&outputs)[0].state, State::Open, "{timed_out}");
        act(&mut core, &mut pc, at(21), outputs);
        assert_eq!(state(&mut core, 1), State::Open);
        // On the disk already.
        let store = tripwarden_store::Store::open(dir.path(), at(22)).unwrap().0;
        let saved = store.findings(None, 10);
        assert_eq!(saved[0].state, tripwarden_store::State::Open);
        // Dealt with again, it stays so also after the next start.
        pc.failing.clear();
        ran(run_all(&mut core, &mut pc, at(30)).0);
        assert_eq!(state(&mut core, 1), State::Resolved);
        assert!(core.close(at(31)));
        let mut core = open(dir.path(), at(40));
        assert_eq!(state(&mut core, 1), State::Resolved, "{timed_out}");
    }
}

#[test]
fn an_undo_left_half_done_opens_the_finding_at_the_next_start_and_only_then() {
    let dir = tempfile::tempdir().unwrap();
    let (core, mut pc, job) = undo_begun(dir.path(), 1);
    job.run(&mut pc);
    // The service is cut off before the result comes.
    drop(core);
    let mut core = open(dir.path(), at(5));
    assert_eq!(state(&mut core, 1), State::Open);
    // Dealt with again, it stays so.
    ran(run_all(&mut core, &mut pc, at(30)).0);
    assert_eq!(state(&mut core, 1), State::Resolved);
    assert!(core.close(at(31)));
    let mut core = open(dir.path(), at(40));
    assert_eq!(state(&mut core, 1), State::Resolved);
}

#[test]
fn an_undo_left_half_done_is_found_also_in_a_store_that_comes_back() {
    let parent = tempfile::tempdir().unwrap();
    let (earlier, data) = (parent.path().join("earlier"), parent.path().join("data"));
    fs::create_dir(&earlier).unwrap();
    let (core, mut pc, job) = undo_begun(&earlier, 1);
    job.run(&mut pc);
    drop(core);
    let mut core = open(&data, at(30));
    fs::rename(&earlier, &data).unwrap();
    core.tick(at(100));
    assert_eq!(state(&mut core, 1), State::Open);
}
