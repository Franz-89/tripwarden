//! Running, undoing and listing the actions an administrator asked for. The order and the checks
//! are those of `tripwarden-actions`; here every step is recorded, and the finding follows.

use std::collections::BTreeSet;

use tripwarden_actions::{self as actions, Answer, Record, Running, StepEvent, Undoing, plan};
use tripwarden_core::{Action, Finding, Timestamp};
use tripwarden_protocol::{
    ErrorCode, Failure, Outcome, Page, PageLimit, QuarantinedItem, Response, Run, Step, UndoResult,
};
use tripwarden_store::{ActionEntry, State, Store};

use crate::archive::Archive;
use crate::core::{Core, Output};
use crate::findings::{Known, is_closed};
use crate::history::{self, Past};
use crate::jobs::Reply;
use crate::requests::{code, unfit};
use crate::shown::Decision;

/// What an administrator asked for, while it is carried out one job at a time.
pub(crate) struct Work {
    /// The number that its answer carries.
    pub request: u64,
    log: Log,
    doing: Doing,
}

enum Doing {
    Run {
        running: Running,
        /// The actions left out by the checks.
        refused: Vec<Action>,
        /// The finding as it was when something new was last found about it, or at the start.
        seen: Option<Known>,
        /// The first step that counts for closing the finding: something new was found after
        /// those before it.
        counted: u32,
        /// When it was asked for the finding had a process, with a command line, that the user
        /// had not seen: they have not decided about all of it, so this does not close it.
        unseen: bool,
    },
    Undo {
        undoing: Undoing,
        chosen: Vec<Chosen>,
    },
    Delete {
        step: u32,
        action: Action,
        /// What the container is found with, until the deletion begins.
        undo: Option<Vec<u8>>,
        deleted: bool,
    },
}

/// A step that was asked to be undone.
struct Chosen {
    /// Its number in the request.
    position: u32,
    step: u32,
    /// What to answer when there was nothing to try.
    untried: Option<Failure>,
}

/// Writes down what happens to the steps of one run.
struct Log {
    run: u64,
    /// The finding the run was asked for, which the history keeps also after it became part of
    /// another.
    finding: u64,
    /// When the first step was recorded.
    at: Option<Timestamp>,
    /// Steps whose start is on the disk with the data to undo them.
    undoable: BTreeSet<u32>,
    /// Why the first record that failed did.
    error: Option<ErrorCode>,
}

/// Whether a version of a finding warns, and the last one does not, of a proxy that one of the
/// actions at these positions of the last one leaves without its program.
fn warns_of_more(waiting: &Finding, last: &Finding, chosen: &[u32]) -> bool {
    let chosen = chosen.iter().filter_map(|&position| {
        let action = last.actions.get(usize::try_from(position).ok()?)?;
        last.program_of(action)
    });
    let mut programs = chosen.filter(|program| !last.proxy_programs.contains(program));
    programs.any(|program| waiting.proxy_programs.contains(program))
}

impl Work {
    /// The number of the finding when the run was asked for. What it is called now is for
    /// [`Findings::current`](crate::findings::Findings::current) to say.
    pub fn finding(&self) -> u64 {
        self.log.finding
    }
}

impl Log {
    fn new(run: u64, finding: u64) -> Self {
        Self {
            run,
            finding,
            at: None,
            undoable: BTreeSet::new(),
            error: None,
        }
    }

    fn record(
        &mut self,
        archive: &mut Archive,
        now: Timestamp,
        record: &Record,
    ) -> Result<(), ErrorCode> {
        let entry = ActionEntry {
            run: self.run,
            step: record.step,
            finding: self.finding,
            action: record.action.clone(),
            at: now,
            event: history::to_store(&record.event),
        };
        archive.record_action(entry).map_err(|error| {
            let code = code(&error);
            *self.error.get_or_insert(code)
        })?;
        self.at.get_or_insert(now);
        if matches!(record.event, StepEvent::Started { undo: Some(_) }) {
            self.undoable.insert(record.step);
        }
        Ok(())
    }

    /// Records a step that was refused before running; `false` when the history does not have it.
    fn refuse(
        &mut self,
        archive: &mut Archive,
        now: Timestamp,
        step: u32,
        action: &Action,
    ) -> bool {
        let mut record = |event| {
            let action = action.clone();
            let record = Record {
                step,
                action,
                event,
            };
            self.record(archive, now, &record)
        };
        let refused = actions::Outcome::Failed(actions::Failure::Refused);
        let started = record(StepEvent::Started { undo: None }).is_ok();
        if started {
            let _ = record(StepEvent::Finished(refused));
        }
        started
    }
}

impl Core {
    fn store(&self) -> Result<&Store, ErrorCode> {
        self.archive.store().ok_or(ErrorCode::Internal)
    }

    pub(crate) fn list_history(
        &self,
        cursor: Option<u64>,
        limit: PageLimit,
    ) -> Result<Response, ErrorCode> {
        let store = self.store()?;
        let entries = store.steps(cursor.map(|run| (run, 0)), usize::MAX);
        let mut failed = None;
        let runs = entries
            .chunk_by(|one, other| one.run == other.run)
            .map_while(|run| {
                let steps = history::read(store, run).map_err(|error| failed = Some(code(&error)));
                Some((run.first()?.run, steps.ok()?))
            })
            .filter_map(|(run, steps)| {
                let first = steps.first()?;
                Some(Run {
                    run,
                    finding: first.finding,
                    at: first.at,
                    steps: steps.into_iter().map(Step::from).collect(),
                })
            });
        let page = Page::fill(runs, limit, |run| run.run).map_err(unfit)?;
        failed.map_or(Ok(Response::History(page)), Err)
    }

    /// The files put in quarantine that can still be restored, latest first. Their sizes are those
    /// last read; reading them again is left for later.
    pub(crate) fn list_quarantine(
        &mut self,
        cursor: Option<u64>,
        limit: PageLimit,
    ) -> Result<Response, ErrorCode> {
        let store = self.store()?;
        let mut failed = None;
        let mut looked_at = Vec::new();
        let items = store
            .steps(cursor.map(history::place), usize::MAX)
            .into_iter()
            .filter(|entry| entry.undoable)
            .map_while(|entry| {
                let past = history::step(store, entry.run, entry.step);
                let past = past.map_err(|error| failed = Some(code(&error)));
                Some((entry.run, past.ok()?))
            })
            .filter_map(|(run, past)| {
                let past = past?;
                past.quarantined()?;
                let item = history::item(run, past.step)?;
                looked_at.push(item);
                let size = self.jobs.sizes.of(item)?;
                let Action::Quarantine { path, sha256 } = past.action else {
                    return None;
                };
                Some(QuarantinedItem {
                    item,
                    at: past.at,
                    finding: past.finding,
                    path,
                    sha256,
                    size,
                })
            });
        let page = Page::fill(items, limit, |item| item.item).map_err(unfit)?;
        self.jobs.sizes.want(looked_at);
        failed.map_or(Ok(Response::QuarantineList(page)), Err)
    }

    pub(crate) fn run_actions(
        &mut self,
        id: u64,
        revision: u64,
        chosen: &[u32],
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        if self.settings.observe_only {
            return Err(ErrorCode::ObserveOnly);
        }
        let last = |core: &Self| {
            let stored = core.archive.finding(id).map_err(|error| code(&error))?;
            stored.ok_or(ErrorCode::NotFound)
        };
        let mut stored = last(self)?;
        let decision = Decision::Run(chosen);
        if !self.still_holds(&stored, revision, decision) {
            return Err(ErrorCode::Changed);
        }
        let waiting = self.pace.waiting(id);
        // What waits is accepted before anything is done. A version with a warning never waits,
        // but here one that nobody has read would cost them the internet.
        if waiting.is_some_and(|waiting| warns_of_more(waiting, &stored.finding, chosen)) {
            self.accept_held(id, now, out);
            return Err(ErrorCode::Changed);
        }
        // The process to end is the one that runs now, when it is another run of the same.
        if waiting.is_some_and(|waiting| self.runs_the_same(waiting, &stored.finding)) {
            self.accept_held(id, now, out);
            stored = last(self)?;
        }
        let finding = stored.finding;
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
        let chosen = positions(chosen, finding.actions.len()).filter(|_| !is_closed(state));
        let chosen = chosen.ok_or(ErrorCode::InvalidRequest)?;
        if chosen.is_empty() && !finding.actions.is_empty() {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.archive.is_unsaved(id) {
            return Err(ErrorCode::StorageFull);
        }
        if finding.actions.is_empty() {
            // Nothing can be done about it: the user has seen it, and closes it.
            self.close_seen(&finding, State::Resolved, now, out)?;
            return Ok(Reply::Now(Response::Done));
        }

        let chosen: Vec<usize> = chosen.into_iter().collect();
        let plan = plan(&finding, &chosen, &self.windows).map_err(|_| ErrorCode::Internal)?;
        let refused = plan.refused().iter();
        let refused = refused.filter_map(|refusal| finding.actions.get(refusal.position));
        let run = self.archive.start_run().map_err(|error| code(&error))?;
        // The plan is of what the user saw. From here on the finding is compared with what is
        // done, so it must say all that is known of it.
        let unseen = self.pace.hides_a_line(id, &finding);
        self.accept_held(id, now, out);
        let doing = Doing::Run {
            refused: refused.cloned().collect(),
            running: Running::new(plan),
            seen: self.findings.dealt_with(id),
            counted: 0,
            unseen,
        };
        self.begin(run, id, doing, now, out)
    }

    fn begin(
        &mut self,
        run: u64,
        finding: u64,
        doing: Doing,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let request = self.jobs.number();
        let work = Work {
            request,
            log: Log::new(run, finding),
            doing,
        };
        let result = self.go_on(work, None, false, now, out);
        result.map_or(Ok(Reply::Later(request)), |ended| ended.map(Reply::Now))
    }

    /// Takes the `answer` to the last job of the work, if there was one, and goes on until the
    /// next. When there is none returns what to answer to who asked. After a job that was `lost`
    /// nothing more is begun: it may still be running.
    pub(crate) fn go_on(
        &mut self,
        mut work: Work,
        answer: Option<Answer>,
        lost: bool,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Option<Result<Response, ErrorCode>> {
        // An administrator who turns the actions off, or stops the service, does not have to wait
        // for the steps still to come.
        let turned_off = self.settings.observe_only && matches!(work.doing, Doing::Run { .. });
        let halted = self.stopping || turned_off;
        // What was only prepared has changed nothing: its change does not begin either.
        let answer = answer.map(|answer| match answer {
            Answer::Prepared(Ok(_)) if halted => Answer::Prepared(Err(actions::Failure::Refused)),
            answer => answer,
        });
        let same_step = answer.and_then(|answer| self.take_answer(&mut work, answer, now, out));
        let next = if same_step.is_some() || lost || halted {
            same_step
        } else {
            self.next_step(&mut work, now)
        };
        if let Some(job) = next {
            self.wait_for(work, job);
            return None;
        }
        Some(self.end(work, now, out))
    }

    /// What to answer now that there is nothing left to do.
    fn end(
        &mut self,
        work: Work,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        let Work { log, doing, .. } = work;
        match doing {
            Doing::Run {
                running,
                refused,
                counted,
                unseen,
                ..
            } => {
                let counted = (!unseen).then_some(counted);
                self.end_run(log, running, &refused, counted, now, out)
            }
            Doing::Undo { undoing, chosen } => {
                let items = chosen.iter().filter_map(|c| history::item(log.run, c.step));
                self.jobs.sizes.want(items);
                end_undo(&log, undoing, &chosen)
            }
            Doing::Delete { deleted: true, .. } => Ok(Response::Done),
            Doing::Delete { step, .. } => {
                self.jobs.sizes.want(history::item(log.run, step));
                Err(log.error.unwrap_or(ErrorCode::Internal))
            }
        }
    }

    /// Begins the next step of the work, or does not when it cannot be recorded.
    fn next_step(&mut self, work: &mut Work, now: Timestamp) -> Option<actions::Job> {
        let Work { log, doing, .. } = work;
        let mut record = |record: &Record| log.record(&mut self.archive, now, record);
        match doing {
            Doing::Run { running, .. } => running.next_job(),
            Doing::Undo { undoing, .. } => undoing.next_job(record),
            Doing::Delete {
                step, action, undo, ..
            } => {
                let undo = undo.take()?;
                // It begins like an undo, which can be left half done: until the end is recorded,
                // the system says whether the file is still there.
                let begun = record(&Record {
                    step: *step,
                    action: action.clone(),
                    event: StepEvent::UndoStarted,
                });
                begun.ok().map(|()| actions::Job::Discard(undo))
            }
        }
    }

    /// Records how the last job of the work ended. Returns the one that goes on with the same
    /// step, if any.
    fn take_answer(
        &mut self,
        work: &mut Work,
        answer: Answer,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Option<actions::Job> {
        let Work { log, doing, .. } = work;
        let (finding, run) = (self.findings.current(log.finding), log.run);
        match doing {
            Doing::Run {
                running,
                seen,
                counted,
                ..
            } => {
                let step = running.step();
                let ended = matches!(answer, Answer::Ended(_));
                if self.has_news(finding, seen.as_ref(), now) {
                    // It may have come after what this step did, too.
                    *counted = step.saturating_add(u32::from(ended));
                    *seen = self.findings.dealt_with(finding);
                }
                let next =
                    running.take(answer, |record| log.record(&mut self.archive, now, record));
                if let Some(item) = history::item(run, step) {
                    let sizes = &mut self.jobs.sizes;
                    if matches!(next, Some(actions::Job::Execute(Action::Quarantine { .. }))) {
                        sizes.absent(item);
                    } else if ended {
                        sizes.forget(item);
                        sizes.want([item]);
                    }
                }
                if ended {
                    self.forget_moved_by(run);
                }
                next
            }
            Doing::Undo { undoing, .. } => {
                let unknown = matches!(answer, Answer::Ended(Err(f)) if f.is_unknown());
                let may_be_back = unknown || answer == Answer::Ended(Ok(()));
                let step = undoing
                    .current()
                    .map(|(step, action)| (step, action.clone()));
                undoing.take(answer, |record| log.record(&mut self.archive, now, record));
                // Before going on: an interruption must not leave closed what may be back.
                if may_be_back && self.reopen(finding, now, out) && unknown {
                    // The finding says it now: the next start has nothing left to say.
                    if let Some((step, action)) = step {
                        self.settle_undo(run, step, log.finding, action, now);
                    }
                }
                None
            }
            Doing::Delete {
                step,
                action,
                deleted,
                ..
            } => {
                let mut record = |event| {
                    let record = Record {
                        step: *step,
                        action: action.clone(),
                        event,
                    };
                    let _ = log.record(&mut self.archive, now, &record);
                };
                match answer {
                    Answer::Ended(Ok(()) | Err(actions::Failure::AlreadyGone)) => {
                        // When this is not recorded the file is gone all the same, and not listed.
                        record(StepEvent::Finished(actions::Outcome::AlreadyGone));
                        *deleted = true;
                        if let Some(item) = history::item(run, *step) {
                            self.jobs.sizes.absent(item);
                        }
                    }
                    Answer::Ended(Err(failure)) if !failure.is_unknown() => {
                        record(StepEvent::UndoFinished(Err(failure)));
                    }
                    // Left half done: nobody knows whether the file is still there.
                    _ => {}
                }
                None
            }
        }
    }

    /// Opens a resolved finding again, and puts that on the disk. `false` when that cannot be.
    fn reopen(&mut self, id: u64, now: Timestamp, out: &mut Vec<Output>) -> bool {
        if self.findings.state(id) != Some(State::Resolved) {
            return true;
        }
        self.set_state(id, State::Open, now, out).is_ok() && self.archive.sync().is_ok()
    }

    /// Records that nobody will know how an undo ended.
    fn settle_undo(&mut self, run: u64, step: u32, finding: u64, action: Action, now: Timestamp) {
        let _ = self.archive.record_action(ActionEntry {
            run,
            step,
            finding,
            action,
            at: now,
            event: history::to_store(&StepEvent::UndoFinished(Err(actions::Failure::Other(258)))),
        });
    }

    /// Opens the findings of the undos that an earlier end of the service left half done: what
    /// they were restoring may be back. A deletion cut off half way looks the same in the
    /// history, and opens its finding too.
    pub(crate) fn recover_undos(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        let Some(store) = self.archive.store() else {
            return;
        };
        let steps = store.steps(None, usize::MAX).into_iter();
        for entry in steps.filter(|entry| entry.half_undone).collect::<Vec<_>>() {
            let past = self
                .archive
                .store()
                .map(|s| history::step(s, entry.run, entry.step));
            let Some(Ok(Some(past))) = past else {
                continue;
            };
            let finding = self.findings.current(entry.finding);
            if self.reopen(finding, now, out) {
                self.settle_undo(entry.run, entry.step, entry.finding, past.action, now);
            }
        }
    }

    /// Closes the finding when everything was done, and tells what was.
    fn end_run(
        &mut self,
        mut log: Log,
        running: Running,
        refused_actions: &[Action],
        counted: Option<u32>,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        let report = running.report();
        // First the steps that the history has, so that positions are the same in both.
        let mut steps = Vec::new();
        let mut not_run = Vec::new();
        let planned = report.steps.len();
        for step in report.steps {
            let started = step.outcome.is_some();
            let outcome = step.outcome.filter(|_| step.recorded);
            let outcome = outcome.map(|outcome| history::outcome(&outcome));
            let shown = Step {
                can_undo: matches!(outcome, None | Some(Outcome::Done))
                    && log.undoable.contains(&step.step),
                action: step.action,
                outcome,
                undone: false,
            };
            if started {
                steps.push(shown);
            } else {
                not_run.push(refused(shown.action));
            }
        }
        for (step, action) in (0u32..).skip(planned).zip(refused_actions) {
            if log.refuse(&mut self.archive, now, step, action) {
                steps.push(refused(action.clone()));
            } else {
                not_run.push(refused(action.clone()));
            }
        }
        if steps.is_empty()
            && let Some(error) = log.error
        {
            return Err(error);
        }
        steps.extend(not_run);

        let id = self.findings.current(log.finding);
        // As it is now, which may be more than what was asked for.
        if let Ok(Some(stored)) = self.archive.finding(id)
            && !is_closed(self.findings.state(id).unwrap_or(stored.entry.state))
            && counted.is_some_and(|counted| self.is_all_done(&stored.finding, log.run, counted))
            && self.set_state(id, State::Resolved, now, out).is_ok()
        {
            // The steps are on the disk. If this is not, the finding is open after a power cut.
            let _ = self.archive.sync();
        }
        Ok(Response::Ran(Run {
            run: log.run,
            finding: log.finding,
            at: log.at.unwrap_or(now),
            steps,
        }))
    }

    /// What the user left where it was, by dismissing a finding, is not what `run` has moved away.
    fn forget_moved_by(&mut self, run: u64) {
        let dismissed = self.findings.in_state(State::Dismissed);
        if dismissed.is_empty() {
            return;
        }
        let mut moved = self.archive.moved_files();
        moved.retain(|moved| moved.run == run);
        for id in dismissed {
            // It was dismissed before.
            self.findings.forget_moved(id, 0, &moved);
        }
    }

    /// Whether everything a finding proposes was done, by `run` from its step `counted` on or
    /// before it, and still holds.
    fn is_all_done(&self, finding: &Finding, run: u64, counted: u32) -> bool {
        let Ok(store) = self.store() else {
            return false;
        };
        let all: Vec<usize> = (0..finding.actions.len()).collect();
        let Ok(plan) = plan(finding, &all, &self.windows) else {
            return false;
        };
        // What was done before the latest clue may have to be done again.
        let latest = finding.clues.iter().map(|clue| clue.at).max();
        let done: Vec<Action> = store
            .steps(None, usize::MAX)
            .into_iter()
            // The steps of this run count also when they were recorded for a finding that
            // has become part of this one since.
            .filter(|entry| entry.finding == finding.id || entry.run == run)
            .filter_map(|entry| {
                let past = history::step(store, entry.run, entry.step).ok()??;
                let counts = if entry.run == run {
                    entry.step >= counted
                } else {
                    Some(past.ended) >= latest
                };
                (counts && past.is_done()).then_some(past.action)
            })
            .collect();
        plan.refused().is_empty() && plan.steps().iter().all(|step| done.contains(&step.action))
    }

    pub(crate) fn undo(
        &mut self,
        run: u64,
        steps: &[u32],
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let past = history::steps(self.store()?, run).map_err(|error| code(&error))?;
        if past.is_empty() {
            return Err(ErrorCode::NotFound);
        }
        let chosen = positions(steps, past.len())
            .filter(|chosen| !chosen.is_empty())
            .ok_or(ErrorCode::InvalidRequest)?;
        self.undo_steps(run, &past, &chosen, now, out)
    }

    pub(crate) fn restore(
        &mut self,
        item: u64,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let (run, step) = history::place(item);
        let past = history::steps(self.store()?, run).map_err(|error| code(&error))?;
        let position = past
            .iter()
            .position(|past| past.step == step && past.quarantined().is_some())
            .ok_or(ErrorCode::NotFound)?;
        self.undo_steps(run, &past, &BTreeSet::from([position]), now, out)
    }

    /// Undoes the steps at the `chosen` positions of a run.
    fn undo_steps(
        &mut self,
        run: u64,
        past: &[Past],
        chosen: &BTreeSet<usize>,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let chosen = || {
            (0u32..)
                .zip(past)
                .enumerate()
                .filter(|(position, _)| chosen.contains(position))
                .map(|(_, found)| found)
        };
        let records: Vec<Record> = chosen()
            .filter_map(|(_, past)| {
                Some(Record {
                    step: past.step,
                    action: past.action.clone(),
                    event: StepEvent::Started {
                        undo: Some(past.undo()?.to_vec()),
                    },
                })
            })
            .collect();
        let doing = Doing::Undo {
            undoing: Undoing::new(&records, None),
            chosen: chosen()
                .map(|(position, past)| Chosen {
                    position,
                    step: past.step,
                    untried: if past.undone {
                        None
                    } else if past.deleted {
                        Some(Failure::AlreadyGone)
                    } else {
                        Some(Failure::Refused)
                    },
                })
                .collect(),
        };
        let finding = past.first().map_or(0, |past| past.finding);
        self.begin(run, finding, doing, now, out)
    }

    /// Deletes a quarantined file for good.
    pub(crate) fn delete(
        &mut self,
        item: u64,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let (run, step) = history::place(item);
        let past = history::step(self.store()?, run, step)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let undo = past.quarantined().ok_or(ErrorCode::NotFound)?.to_vec();
        let doing = Doing::Delete {
            step,
            action: past.action,
            undo: Some(undo),
            deleted: false,
        };
        self.begin(run, past.finding, doing, now, out)
    }
}

/// What to answer about each step that was asked to be undone.
fn end_undo(log: &Log, undoing: Undoing, chosen: &[Chosen]) -> Result<Response, ErrorCode> {
    let steps = undoing.report().steps;
    let result = |step: &actions::UndoStep| match step.result {
        actions::UndoResult::Finished(result) => Some(result),
        _ => None,
    };
    if !steps.iter().any(|step| result(step).is_some())
        && let Some(error) = log.error
    {
        return Err(error);
    }
    let results = chosen.iter().map(|chosen| {
        let step = steps.iter().find(|step| step.step == chosen.step);
        UndoResult {
            step: chosen.position,
            failed: match step.and_then(result) {
                Some(result) => result.err().map(history::failure),
                None => chosen.untried,
            },
        }
    });
    Ok(Response::Undone(results.collect()))
}

/// The chosen positions, each once; `None` when one is not among `count`.
fn positions(chosen: &[u32], count: usize) -> Option<BTreeSet<usize>> {
    chosen
        .iter()
        .map(|&position| usize::try_from(position).ok().filter(|&at| at < count))
        .collect()
}

fn refused(action: Action) -> Step {
    Step {
        action,
        outcome: Some(Outcome::Failed(Failure::Refused)),
        can_undo: false,
        undone: false,
    }
}
