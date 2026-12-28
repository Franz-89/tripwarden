//! Running, undoing and listing the actions an administrator asked for. The order and the checks
//! are those of `tripwarden-actions`; here every step is recorded, and the finding follows.

use std::collections::{BTreeMap, BTreeSet};

use tripwarden_actions::{self as actions, Record, StepEvent, System, plan};
use tripwarden_core::{Action, Finding, Timestamp, WinPath};
use tripwarden_protocol::{
    ErrorCode, Failure, Outcome, Page, PageLimit, QuarantinedItem, Response, Run, Step, UndoResult,
};
use tripwarden_store::{ActionEntry, State, Store};

use crate::archive::Archive;
use crate::core::{Core, Output};
use crate::history::{self, Past};
use crate::requests::{code, unfit};

/// Writes down what happens to the steps of one run.
struct Recorder<'a> {
    archive: &'a mut Archive,
    run: u64,
    finding: u64,
    now: Timestamp,
    /// Steps whose start is on the disk with the data to undo them.
    undoable: BTreeSet<u32>,
    /// Why the first record that failed did.
    error: Option<ErrorCode>,
}

impl<'a> Recorder<'a> {
    fn new(archive: &'a mut Archive, run: u64, finding: u64, now: Timestamp) -> Self {
        Self {
            archive,
            run,
            finding,
            now,
            undoable: BTreeSet::new(),
            error: None,
        }
    }

    fn record(&mut self, record: &Record) -> Result<(), ErrorCode> {
        let entry = ActionEntry {
            run: self.run,
            step: record.step,
            finding: self.finding,
            action: record.action.clone(),
            at: self.now,
            event: history::to_store(&record.event),
        };
        self.archive.record_action(entry).map_err(|error| {
            let code = code(&error);
            *self.error.get_or_insert(code)
        })?;
        if matches!(record.event, StepEvent::Started { undo: Some(_) }) {
            self.undoable.insert(record.step);
        }
        Ok(())
    }

    /// Records a step that was refused before running; `false` when the history does not have it.
    fn refuse(&mut self, step: u32, action: &Action) -> bool {
        let mut record = |event| {
            let action = action.clone();
            self.record(&Record {
                step,
                action,
                event,
            })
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

    /// The files put in quarantine that can still be restored, latest first.
    pub(crate) fn list_quarantine(
        &self,
        cursor: Option<u64>,
        limit: PageLimit,
        system: &mut impl System,
    ) -> Result<Response, ErrorCode> {
        let store = self.store()?;
        let mut failed = None;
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
                let size = match system.held_size(past.quarantined()?) {
                    Ok(size) => size,
                    Err(actions::Failure::AlreadyGone) => return None,
                    // The file is there: better a wrong size than a file nobody can find.
                    Err(_) => 0,
                };
                let item = history::item(run, past.step)?;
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
        failed.map_or(Ok(Response::QuarantineList(page)), Err)
    }

    pub(crate) fn run_actions(
        &mut self,
        id: u64,
        revision: u64,
        chosen: &[u32],
        system: &mut impl System,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        if self.settings.observe_only {
            return Err(ErrorCode::ObserveOnly);
        }
        let stored = self
            .archive
            .finding(id)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        if stored.entry.revision != revision {
            return Err(ErrorCode::Changed);
        }
        let finding = stored.finding;
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
        let pending = matches!(state, State::Open | State::SetAside);
        let chosen = positions(chosen, finding.actions.len()).filter(|_| pending);
        let chosen = chosen.ok_or(ErrorCode::InvalidRequest)?;
        if chosen.is_empty() && !finding.actions.is_empty() {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.archive.is_unsaved(id) {
            return Err(ErrorCode::StorageFull);
        }
        if finding.actions.is_empty() {
            // Nothing can be done about it: the user has seen it, and closes it.
            self.set_state(id, State::Resolved, now, out)
                .and_then(|()| self.archive.sync())
                .map_err(|error| code(&error))?;
            return Ok(Response::Done);
        }

        let chosen: Vec<usize> = chosen.into_iter().collect();
        let plan = plan(&finding, &chosen, &self.windows).map_err(|_| ErrorCode::Internal)?;
        let run = self.archive.start_run().map_err(|error| code(&error))?;
        let mut recorder = Recorder::new(&mut self.archive, run, id, now);
        let report = actions::run(&plan, system, |record| recorder.record(record));

        // First the steps that the history has, so that positions are the same in both.
        let mut steps = Vec::new();
        let mut not_run = Vec::new();
        for step in report.steps {
            let started = step.outcome.is_some();
            let outcome = step.outcome.filter(|_| step.recorded);
            let outcome = outcome.map(|outcome| history::outcome(&outcome));
            let shown = Step {
                can_undo: matches!(outcome, None | Some(Outcome::Done))
                    && recorder.undoable.contains(&step.step),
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
        for (step, refusal) in (0u32..).skip(plan.steps().len()).zip(plan.refused()) {
            let Some(action) = finding.actions.get(refusal.position) else {
                continue;
            };
            if recorder.refuse(step, action) {
                steps.push(refused(action.clone()));
            } else {
                not_run.push(refused(action.clone()));
            }
        }
        if steps.is_empty()
            && let Some(error) = recorder.error
        {
            return Err(error);
        }
        steps.extend(not_run);

        if self.is_all_done(&finding, run) && self.set_state(id, State::Resolved, now, out).is_ok()
        {
            // The steps are on the disk. If this is not, the finding is open after a power cut.
            let _ = self.archive.sync();
        }
        Ok(Response::Ran(Run {
            run,
            finding: id,
            at: now,
            steps,
        }))
    }

    /// The files each finding has put in quarantine, and that have not been restored since.
    pub(crate) fn moved_away(&self) -> BTreeMap<u64, Vec<WinPath>> {
        let mut moved: BTreeMap<u64, Vec<WinPath>> = BTreeMap::new();
        let Ok(store) = self.store() else {
            return moved;
        };
        for entry in store.steps(None, usize::MAX) {
            if let Ok(Some(past)) = history::step(store, entry.run, entry.step)
                && past.is_done()
                && let Action::Quarantine { path, .. } = past.action
            {
                moved.entry(past.finding).or_default().push(path);
            }
        }
        moved
    }

    /// Whether everything a finding proposes was done, by `run` or before, and still holds.
    fn is_all_done(&self, finding: &Finding, run: u64) -> bool {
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
            .filter(|entry| entry.finding == finding.id)
            .filter_map(|entry| {
                let past = history::step(store, entry.run, entry.step).ok()??;
                let counts = entry.run == run || Some(past.ended) >= latest;
                (counts && past.is_done()).then_some(past.action)
            })
            .collect();
        plan.refused().is_empty() && plan.steps().iter().all(|step| done.contains(&step.action))
    }

    pub(crate) fn undo(
        &mut self,
        run: u64,
        steps: &[u32],
        system: &mut impl System,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        let past = history::steps(self.store()?, run).map_err(|error| code(&error))?;
        if past.is_empty() {
            return Err(ErrorCode::NotFound);
        }
        let chosen = positions(steps, past.len())
            .filter(|chosen| !chosen.is_empty())
            .ok_or(ErrorCode::InvalidRequest)?;
        self.undo_steps(run, &past, &chosen, system, now, out)
    }

    pub(crate) fn restore(
        &mut self,
        item: u64,
        system: &mut impl System,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        let (run, step) = history::place(item);
        let past = history::steps(self.store()?, run).map_err(|error| code(&error))?;
        let position = past
            .iter()
            .position(|past| past.step == step && past.quarantined().is_some())
            .ok_or(ErrorCode::NotFound)?;
        self.undo_steps(run, &past, &BTreeSet::from([position]), system, now, out)
    }

    /// Undoes the steps at the `chosen` positions of a run.
    fn undo_steps(
        &mut self,
        run: u64,
        past: &[Past],
        chosen: &BTreeSet<usize>,
        system: &mut impl System,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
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
        let finding = past.first().map_or(0, |past| past.finding);
        let mut recorder = Recorder::new(&mut self.archive, run, finding, now);
        let report = actions::undo(&records, None, system, |record| recorder.record(record));
        let ran = |result| matches!(result, actions::UndoResult::Finished(_));
        let nothing_ran = !report.steps.iter().any(|step| ran(step.result));
        if nothing_ran && let Some(error) = recorder.error {
            return Err(error);
        }

        let results = chosen().map(|(position, past)| {
            let result = report.steps.iter().find(|step| step.step == past.step);
            let failed = match result.map(|step| step.result) {
                Some(actions::UndoResult::Finished(result)) => result.err().map(history::failure),
                None if past.undone => None,
                None if past.deleted => Some(Failure::AlreadyGone),
                _ => Some(Failure::Refused),
            };
            UndoResult {
                step: position,
                failed,
            }
        });
        let response = Response::Undone(results.collect());
        let restored =
            |step: &actions::UndoStep| matches!(step.result, actions::UndoResult::Finished(Ok(())));
        if report.steps.iter().any(restored)
            && self.findings.state(finding) == Some(State::Resolved)
            && self.set_state(finding, State::Open, now, out).is_ok()
        {
            let _ = self.archive.sync();
        }
        Ok(response)
    }

    /// Deletes a quarantined file for good.
    pub(crate) fn delete(
        &mut self,
        item: u64,
        system: &mut impl System,
        now: Timestamp,
    ) -> Result<(), ErrorCode> {
        let (run, step) = history::place(item);
        let past = history::step(self.store()?, run, step)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let undo = past.quarantined().ok_or(ErrorCode::NotFound)?;
        let mut recorder = Recorder::new(&mut self.archive, run, past.finding, now);
        let mut record = |event| {
            recorder.record(&Record {
                step,
                action: past.action.clone(),
                event,
            })
        };
        // It begins like an undo, which can be left half done: until the end is recorded, the
        // system says whether the file is still there.
        record(StepEvent::UndoStarted)?;
        match system.discard(undo) {
            Ok(()) | Err(actions::Failure::AlreadyGone) => {
                // When this is not recorded the file is gone all the same, and not listed.
                let _ = record(StepEvent::Finished(actions::Outcome::AlreadyGone));
                Ok(())
            }
            Err(failure) => {
                let _ = record(StepEvent::UndoFinished(Err(failure)));
                Err(ErrorCode::Internal)
            }
        }
    }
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
