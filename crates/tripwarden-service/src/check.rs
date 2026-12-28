//! The full check of the PC that a user can ask for: its number, who asked for it, how often
//! that can be done and how it ended. Everything here is kept in memory only.

use tripwarden_core::Timestamp;
use tripwarden_protocol::{
    Caller, CheckOutcome, CheckResult, ErrorCode, Response, Starter, StoppedBy, UserId, Who,
};

use crate::core::CheckProgress;

/// The least time between the starts of two checks of one user who is not an administrator. A
/// check takes about 25 seconds of a quarter of a core: five minutes keep one user to a twelfth
/// of the time, and are short for who has a reason to check again. Counted from the start, so
/// that stopping and starting again does not get around it.
const WAIT: i64 = 5 * 60_000;
/// Users remembered while they wait. While all places are taken, one more user waits too: making
/// room would let many users make the service forget one of them.
const MAX_WAITING: usize = 64;

struct Running {
    number: u64,
    by: Starter,
    author: Option<UserId>,
    stopped: Option<StoppedBy>,
    done: u32,
    total: u32,
}

#[derive(Default)]
pub(crate) struct Checks {
    last_number: u64,
    running: Option<Running>,
    /// The last one that ended, and the user who had asked for it.
    ended: Option<(CheckResult, Option<UserId>)>,
    /// Who asked for one lately, and when. A caller without identifier has a place too: all of
    /// them share it.
    waiting: Vec<(Option<UserId>, Timestamp)>,
}

/// Whether `who` is the user who asked. Without an identifier nobody is.
fn is_author(author: &Option<UserId>, who: &Who) -> bool {
    author.is_some() && *author == who.user
}

/// Milliseconds left to wait after a start at `since`. A clock moved to before it, or far after
/// it, ends the wait: it never lasts longer than [`WAIT`].
fn left(since: Timestamp, now: Timestamp) -> Option<i64> {
    let waited = now.0.saturating_sub(since.0);
    (0..WAIT).contains(&waited).then(|| WAIT - waited)
}

impl Checks {
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Begins the check that `who` asks for, or says why not.
    pub fn ask(&mut self, who: &Who, now: Timestamp) -> Result<u64, Response> {
        if let Some(running) = &self.running {
            return Err(Response::CheckRunning {
                number: running.number,
                by: running.by,
                yours: is_author(&running.author, who),
            });
        }
        let by = match who.caller {
            Caller::Administrator => Starter::Administrator,
            Caller::User => {
                self.make_wait(&who.user, now)?;
                Starter::User
            }
        };
        Ok(self.begin(by, who.user.clone()))
    }

    /// Takes note that a user starts a check now, unless they must still wait.
    fn make_wait(&mut self, user: &Option<UserId>, now: Timestamp) -> Result<(), Response> {
        self.waiting
            .retain(|&(_, since)| left(since, now).is_some());
        let own = self.waiting.iter().find(|(other, _)| other == user);
        let wait = match own {
            Some(&(_, since)) => left(since, now),
            // Until the first place is free.
            None if self.waiting.len() >= MAX_WAITING => {
                let all = self.waiting.iter();
                all.filter_map(|&(_, since)| left(since, now)).min()
            }
            None => None,
        };
        if let Some(wait) = wait {
            let seconds = u32::try_from((wait + 999) / 1_000).unwrap_or(u32::MAX);
            return Err(Response::CheckTooSoon { seconds });
        }
        self.waiting.push((user.clone(), now));
        Ok(())
    }

    fn begin(&mut self, by: Starter, author: Option<UserId>) -> u64 {
        self.last_number += 1;
        self.running = Some(Running {
            number: self.last_number,
            by,
            author,
            stopped: None,
            done: 0,
            total: 0,
        });
        self.last_number
    }

    /// A check that nobody asked for goes on: the service began it.
    pub fn found_running(&mut self) -> bool {
        let new = self.running.is_none();
        if new {
            self.begin(Starter::Service, None);
        }
        new
    }

    /// `true` when there is something new to tell.
    pub fn advance(&mut self, done: u32, total: u32) -> bool {
        let Some(running) = &mut self.running else {
            return false;
        };
        let new = (running.done, running.total) != (done, total);
        (running.done, running.total) = (done, total);
        new
    }

    /// `who` wants the check ended, the one with `number` if they say which: `Ok(true)` when
    /// there is one to end, `Err` when it is not under way or not for them to do.
    pub fn stop(&mut self, who: &Who, number: Option<u64>) -> Result<bool, ErrorCode> {
        let under_way = self.running.as_ref().map(|running| running.number);
        if number.is_some() && number != under_way {
            return Err(ErrorCode::NotFound);
        }
        let Some(running) = &mut self.running else {
            return Ok(false);
        };
        // The programs of a user who is an administrator carry the same identifier with and
        // without elevation: what was asked for with it is not stopped without it.
        let same_rank = running.by != Starter::Administrator || who.caller == Caller::Administrator;
        let by = if same_rank && is_author(&running.author, who) {
            StoppedBy::Author
        } else if who.caller == Caller::Administrator {
            StoppedBy::Administrator
        } else {
            return Err(ErrorCode::OthersCheck);
        };
        running.stopped.get_or_insert(by);
        Ok(true)
    }

    /// Ends the check under way, if there is one, as `progress` says.
    pub fn end(&mut self, progress: CheckProgress, analyses_waiting: u32) -> Option<CheckResult> {
        let running = self.running.take()?;
        let outcome = match (progress, running.stopped) {
            (CheckProgress::Complete, _) => CheckOutcome::Complete,
            (_, Some(by)) => CheckOutcome::Stopped(by),
            (CheckProgress::ServiceStopping, None) => CheckOutcome::ServiceStopping,
            (_, None) => CheckOutcome::Incomplete,
        };
        let result = CheckResult {
            number: running.number,
            by: running.by,
            outcome,
            items_read: running.done,
            items_not_read: running.total.saturating_sub(running.done),
            analyses_waiting,
        };
        self.ended = Some((result, running.author));
        Some(result)
    }

    /// How the last check ended, for `who`.
    pub fn last(&self, who: &Who) -> Response {
        Response::LastCheck {
            check: self.ended.as_ref().map(|&(result, _)| result),
            yours: self
                .ended
                .as_ref()
                .is_some_and(|(_, author)| is_author(author, who)),
        }
    }
}
