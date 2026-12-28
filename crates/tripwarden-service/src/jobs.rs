//! What the core asks to be done on the PC: one thing at a time, without waiting for it.

use std::collections::{BTreeMap, BTreeSet};

use tripwarden_actions::{self as actions, Answer, Failure, System};
use tripwarden_core::Timestamp;
use tripwarden_protocol::Response;

use crate::actions::Work;
use crate::core::{Core, Output};
use crate::history;

/// Quarantined files measured by one job, and looked for among the steps of the history.
const MEASURED: usize = 100;

/// Something to be done on the PC, on any thread: its result goes to [`Core::job_done`], and only
/// then the next one is handed out. When no result will come, say so with [`Core::job_lost`].
///
/// All jobs must run on the same [`System`], in the order in which they are handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    number: u64,
    finding: u64,
    what: actions::Job,
}

impl Job {
    /// What [`Core::job_lost`] is told.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The finding it is about; zero for a job about none.
    pub fn finding(&self) -> u64 {
        self.finding
    }

    /// For the log, and to choose how long to wait.
    pub fn what(&self) -> &actions::Job {
        &self.what
    }

    pub fn run(&self, system: &mut impl System) -> JobResult {
        JobResult {
            number: self.number,
            answer: self.what.run(system),
        }
    }
}

/// What came of a [`Job`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResult {
    number: u64,
    answer: Answer,
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Now(Response),
    /// It comes as [`Output::Answer`] with this number, when the last job has ended or the file
    /// that was asked for has been read. Several may be waited for at a time.
    Later(u64),
}

/// A job that has not come back.
struct HandedOut {
    number: u64,
    /// The answer to take if it never does.
    lost: Answer,
    /// The files it measures. `None` for a job of the work under way.
    measures: Option<Vec<u64>>,
}

#[derive(Default)]
pub(crate) struct Jobs {
    /// The last number given to a job or to a request.
    last: u64,
    out: Option<HandedOut>,
    /// What an administrator asked for, while it is carried out.
    pub work: Option<Work>,
    /// The next job of the work, until the one handed out comes back.
    next: Option<actions::Job>,
    pub sizes: Sizes,
}

impl Jobs {
    pub fn number(&mut self) -> u64 {
        self.last += 1;
        self.last
    }
}

/// How large the files in quarantine are, as far as is known: a list does not wait for the PC.
#[derive(Default)]
pub(crate) struct Sizes {
    /// By the number of the file. `None` when nothing is kept for it.
    known: BTreeMap<u64, Option<u64>>,
    /// Those to measure.
    wanted: BTreeSet<u64>,
}

impl Sizes {
    /// The size of a file; `None` when it is not there. Zero when that is not known: better a
    /// wrong size than a file nobody can find.
    pub fn of(&self, item: u64) -> Option<u64> {
        self.known.get(&item).copied().unwrap_or(Some(0))
    }

    /// Measures some files, again if they were already.
    pub fn want(&mut self, items: impl IntoIterator<Item = u64>) {
        self.wanted.extend(items);
    }

    /// Nothing is kept for a file: not yet, or no longer.
    pub fn absent(&mut self, item: u64) {
        self.known.insert(item, None);
    }

    /// Nobody knows any more whether something is kept for a file.
    pub fn forget(&mut self, item: u64) {
        self.known.remove(&item);
    }

    fn take(&mut self, items: Vec<u64>, answer: Answer) {
        let Answer::Measured(sizes) = answer else {
            return;
        };
        for (item, size) in items.into_iter().zip(sizes) {
            match size {
                Ok(size) => {
                    self.known.insert(item, Some(size));
                }
                Err(Failure::AlreadyGone) => self.absent(item),
                // One that was not there may be. A size that was read does not change.
                Err(_) if self.of(item).is_none() => self.forget(item),
                Err(_) => {}
            }
        }
    }
}

impl Core {
    /// Takes the result of a job. One that is not expected, because it was given already or the
    /// job was said to be lost, changes nothing: what the history says of a lost job, that its
    /// outcome is not known, stays true and can be undone.
    pub fn job_done(&mut self, result: JobResult, now: Timestamp) -> Vec<Output> {
        self.job_ended(result.number, Some(result.answer), now)
    }

    /// No result will come from the job with this number. Its step is left as an interruption
    /// would leave it, the steps after it are not run, and the request is answered.
    ///
    /// The job may still be running: the next one must wait for it, or be lost too.
    pub fn job_lost(&mut self, number: u64, now: Timestamp) -> Vec<Output> {
        self.job_ended(number, None, now)
    }

    fn job_ended(&mut self, number: u64, answer: Option<Answer>, now: Timestamp) -> Vec<Output> {
        let mut out = Vec::new();
        let Some(ended) = self.jobs.out.take_if(|out| out.number == number) else {
            return out;
        };
        let lost = answer.is_none();
        let answer = answer.unwrap_or(ended.lost);
        // The files just moved are measured at once, the others a few at every tick.
        let mut measure = false;
        if let Some(items) = ended.measures {
            self.jobs.sizes.take(items, answer);
        } else if let Some(work) = self.jobs.work.take() {
            let request = work.request;
            if let Some(result) = self.go_on(work, Some(answer), lost, now, &mut out) {
                let response = result.unwrap_or_else(Response::Error);
                // Who asked comes before who only listens.
                out.insert(0, Output::Answer { request, response });
                measure = true;
            }
        }
        self.tell_status(&mut out);
        self.hand_out(measure, &mut out);
        out
    }

    /// Ends the work whose next job waits behind a measurement, when that job may not begin any
    /// more: nothing is changed once stopping, and no action is run while only observing.
    pub(crate) fn refuse_waiting(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        let refused = Err(Failure::Refused);
        let answer = match &self.jobs.next {
            Some(actions::Job::Prepare(_)) if self.stopping || self.settings.observe_only => {
                Answer::Prepared(Err(Failure::Refused))
            }
            Some(actions::Job::Undo(_) | actions::Job::Discard(_)) if self.stopping => {
                Answer::Ended(refused)
            }
            _ => return,
        };
        self.jobs.next = None;
        if let Some(work) = self.jobs.work.take() {
            let request = work.request;
            if let Some(result) = self.go_on(work, Some(answer), false, now, out) {
                let response = result.unwrap_or_else(Response::Error);
                out.insert(0, Output::Answer { request, response });
            }
        }
    }

    /// The next job of the work under way becomes the one to hand out.
    pub(crate) fn wait_for(&mut self, work: Work, job: actions::Job) {
        self.jobs.work = Some(work);
        self.jobs.next = Some(job);
    }

    /// Hands out the next job, unless one has not come back. The work comes first; without any,
    /// `measure` allows a few files to be measured.
    pub(crate) fn hand_out(&mut self, measure: bool, out: &mut Vec<Output>) {
        if self.jobs.out.is_some() {
            return;
        }
        let (what, measures) = match self.jobs.next.take() {
            Some(job) => (job, None),
            None if measure && self.jobs.work.is_none() && !self.stopping => {
                let (items, undo) = self.next_to_measure();
                if items.is_empty() {
                    return;
                }
                (actions::Job::Measure(undo), Some(items))
            }
            None => return,
        };
        let number = self.jobs.number();
        self.jobs.out = Some(HandedOut {
            number,
            lost: what.lost(),
            measures,
        });
        out.push(Output::Job(Job {
            number,
            finding: self.jobs.work.as_ref().map_or(0, Work::finding),
            what,
        }));
    }

    /// Some of the files to measure, the latest first, with what was kept to restore them.
    fn next_to_measure(&mut self) -> (Vec<u64>, Vec<Vec<u8>>) {
        let Some(store) = self.archive.store() else {
            return Default::default();
        };
        let sizes = &mut self.jobs.sizes;
        let items = std::iter::from_fn(|| sizes.wanted.pop_last()).take(MEASURED);
        let mut found = Vec::new();
        for item in items.collect::<Vec<_>>() {
            let (run, step) = history::place(item);
            let past = history::step(store, run, step).ok().flatten();
            match past.as_ref().and_then(history::Past::quarantined) {
                Some(undo) => found.push((item, undo.to_vec())),
                None => sizes.forget(item),
            }
        }
        found.into_iter().unzip()
    }

    /// Looks again at everything that may be in quarantine.
    pub(crate) fn measure_all(&mut self) {
        if let Some(store) = self.archive.store() {
            let steps = store.steps(None, usize::MAX).into_iter();
            let kept = steps.filter(|entry| entry.undoable);
            let items = kept.filter_map(|entry| history::item(entry.run, entry.step));
            self.jobs.sizes.want(items);
        }
    }
}
