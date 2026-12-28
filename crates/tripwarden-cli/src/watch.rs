//! `watch`: the open findings, then what changes.
//!
//! It subscribes before it lists, so that nothing falls between the two, and remembers what it
//! told of each finding, so that nothing is told twice.
//!
//! What is remembered and what is written are both bounded: a flood of findings must not fill the
//! memory or bury the terminal. Each level has its own share of lines, so that a crowd of lesser
//! findings cannot push a high one out. A high one over its share is not left out: it waits for
//! the next window, as it was last heard of.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use tripwarden_core::{Level, Timestamp};
use tripwarden_protocol::{
    CheckResult, ClosingReason, FindingSummary, News, Request, Response, State, Status,
};

use crate::args::{Watch, is_open};
use crate::exit::{Exit, Failure};
use crate::link::{Link, LinkError};
use crate::output;
use crate::run::{Around, Writer, done, listed, unexpected};
use crate::text::finding_line;

/// How long it waits for news before it looks around.
const NEWS_WAIT: Duration = Duration::from_millis(100);
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// A connection that lasted this long was a good one: the waits start again from the first.
const HEALTHY: Duration = Duration::from_secs(30);
/// In each window, the most lines of each kind that news can write.
const WINDOW: Duration = Duration::from_secs(10);
const LINES: u64 = 50;
/// The most findings remembered: more than the service keeps.
const REMEMBERED: usize = 20_000;

/// The kinds of line with a share of their own.
const HIGH: usize = 0;
const REVIEW: usize = 1;
const INFO: usize = 2;
const OTHER: usize = 3;

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Finding {
        finding: output::Summary,
    },
    /// The end of a list: the first one, or the one after a reconnection.
    Listed {
        findings: u64,
        truncated: bool,
    },
    Status {
        status: output::Status,
    },
    CheckEnded {
        check: output::Check,
    },
    ConnectionLost {
        code: &'static str,
        message: String,
        retry_in_seconds: u64,
    },
    Reconnected,
    /// Not written because too many came at once: findings, each once until it is written, and
    /// other lines.
    LeftOut {
        high: u64,
        review: u64,
        info: u64,
        other: u64,
    },
}

/// What was last told of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    revision: u64,
    state: State,
    level: Level,
    first_at: Timestamp,
    last_at: Timestamp,
}

impl From<&FindingSummary> for Seen {
    fn from(finding: &FindingSummary) -> Self {
        Self {
            revision: finding.revision,
            state: finding.state,
            level: finding.level,
            first_at: finding.first_at,
            last_at: finding.last_at,
        }
    }
}

#[derive(Default)]
struct Told(BTreeMap<u64, Seen>);

impl Told {
    fn remember(&mut self, finding: &FindingSummary) {
        if self.0.len() >= REMEMBERED && !self.0.contains_key(&finding.id) {
            self.0.pop_first();
        }
        self.0.insert(finding.id, finding.into());
    }
}

/// The share of lines of each kind in the current window.
struct Share {
    since: Instant,
    used: [u64; 4],
    left: [u64; 4],
}

impl Share {
    fn take(&mut self, kind: usize) -> bool {
        let room = self.used[kind] < LINES;
        if room {
            self.used[kind] += 1;
        }
        room
    }

    fn leave_out(&mut self, kind: usize) {
        self.left[kind] = self.left[kind].saturating_add(1);
    }
}

struct Watcher<'a, 'b> {
    options: Watch,
    json: bool,
    around: &'a Around<'a>,
    out: &'a mut Writer<'b>,
    deadline: Option<Instant>,
    told: Told,
    /// High findings to be told as soon as their share has room, each as it was last heard
    /// of: no more than are remembered, and beyond them the first to come.
    waiting: BTreeMap<u64, FindingSummary>,
    /// Findings left out and not told since, with the kind each was counted as: however often
    /// one changes it is one. No more than are remembered; beyond them each change counts.
    omitted: BTreeMap<u64, usize>,
    /// The protection, the settings and the parts that work, as last told.
    status: Option<Status>,
    share: Share,
    /// A first list was written: what follows is what changed.
    listed: bool,
    subscribed_once: bool,
    found: bool,
    /// Some list was not given to its end.
    cut: bool,
}

pub(crate) fn watch<L: Link>(
    options: Watch,
    json: bool,
    connect: &mut impl FnMut() -> Result<L, LinkError>,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let start = around.clock.now();
    let mut watcher = Watcher {
        options,
        json,
        around,
        out,
        deadline: options
            .for_seconds
            .and_then(|seconds| start.checked_add(Duration::from_secs(seconds))),
        told: Told::default(),
        waiting: BTreeMap::new(),
        omitted: BTreeMap::new(),
        status: None,
        share: Share {
            since: start,
            used: [0; 4],
            left: [0; 4],
        },
        listed: false,
        subscribed_once: false,
        found: false,
        cut: false,
    };
    let mut wait = FIRST_WAIT;
    // Why there is no connection now.
    let mut away = None;
    while !watcher.over() {
        let began = around.clock.now();
        let mut subscribed = false;
        let mut failure = match watcher.session(connect, &mut subscribed) {
            Ok(()) => {
                away = None;
                break;
            }
            Err(failure) => failure,
        };
        // Nothing to wait for at the start, nor when trying again cannot help.
        let hopeless = matches!(
            failure.code,
            "version_mismatch"
                | "connection_refused"
                | "not_the_service"
                | "needs_administrator"
                | "unexpected_answer"
        );
        if !watcher.subscribed_once || hopeless {
            if watcher.found {
                failure.exit = Exit::Found;
            }
            watcher.finish();
            return Err(failure);
        }
        if around.clock.now().saturating_duration_since(began) >= HEALTHY {
            wait = FIRST_WAIT;
        }
        // The same outage is told once for each attempt, so that it is seen to be tried.
        let seconds = wait.as_secs();
        let line = format!("{}; trying again in {seconds} seconds", failure.message);
        watcher.say(
            Event::ConnectionLost {
                code: failure.code,
                message: failure.message.clone(),
                retry_in_seconds: seconds,
            },
            line,
        );
        away = Some(failure);
        watcher.pause(wait);
        wait = (wait * 2).min(LONGEST_WAIT);
    }
    watcher.finish();
    match away {
        _ if watcher.found => Ok(Exit::Found),
        // What happened while away is not known.
        Some(failure) if !watcher.out.stopped() => Err(failure),
        _ if watcher.cut => Ok(Exit::CheckIncomplete),
        _ => Ok(Exit::Done),
    }
}

impl Watcher<'_, '_> {
    /// Whether it was asked to end, or has nobody to write to.
    fn over(&self) -> bool {
        self.out.stopped()
            || (self.around.interrupted)()
            || self
                .deadline
                .is_some_and(|deadline| self.around.clock.now() >= deadline)
            || (self.found && self.options.until_finding)
    }

    fn pause(&mut self, wait: Duration) {
        let until = self.around.clock.now() + wait;
        while !self.over() {
            let left = until.saturating_duration_since(self.around.clock.now());
            if left.is_zero() {
                break;
            }
            self.around.clock.sleep(left.min(NEWS_WAIT));
        }
    }

    /// One connection, from its start until it fails or the command is over.
    fn session<L: Link>(
        &mut self,
        connect: &mut impl FnMut() -> Result<L, LinkError>,
        subscribed: &mut bool,
    ) -> Result<(), Failure> {
        let mut link = connect()?;
        done(link.ask(Request::Subscribe)?)?;
        *subscribed = true;
        if self.subscribed_once {
            self.say(Event::Reconnected, "connected again".to_owned());
        }
        self.subscribed_once = true;
        match link.ask(Request::Status)? {
            Response::Status(status) => self.status(status),
            other => return Err(unexpected(other)),
        }
        self.list(&mut link)?;
        while !self.over() {
            self.roll();
            match link.news(NEWS_WAIT)? {
                // No catch-all arm: new news does not compile until this is decided for it.
                Some(News::Finding(finding)) => self.news(finding),
                Some(News::Status(status)) => self.status(status),
                Some(News::CheckEnded(check)) => self.check_ended(check),
                Some(News::Closing(reason)) => {
                    let why = match reason {
                        ClosingReason::TooManyConnections => "there are too many connections",
                        ClosingReason::TooMuchNews => "too much news was waiting to be read",
                        ClosingReason::ServiceStopping => "the service is stopping",
                    };
                    return Err(LinkError::Lost(why.to_owned()).into());
                }
                Some(News::CheckProgress { .. }) | None => {}
            }
        }
        Ok(())
    }

    /// The first time the open findings; after a reconnection what changed since.
    fn list(&mut self, link: &mut impl Link) -> Result<(), Failure> {
        let mut findings = Vec::new();
        let listing = listed(link, self.around, &mut findings);
        // What waits goes first, if a new window began while there was no connection.
        self.roll();
        let first = !self.listed;
        let mut count = 0;
        for finding in findings {
            let new = match self.seen(finding.id) {
                Some(seen) => seen != Seen::from(&finding),
                None => self.wanted(&finding),
            };
            // The first list is as long as the one of `findings`; later ones have their share.
            if new && self.tell(finding, !first) {
                count += 1;
            }
        }
        // What came before an error was told all the same.
        let truncated = listing?;
        self.cut |= truncated;
        self.listed = true;
        let mut line = if first {
            format!("open findings: {count}")
        } else {
            format!("changed while away: {count}")
        };
        if truncated {
            line.push_str("; the list is cut, there is more");
        }
        self.say(
            Event::Listed {
                findings: count,
                truncated,
            },
            line,
        );
        Ok(())
    }

    /// The last that was heard of a finding that was told, or that waits to be.
    fn seen(&self, id: u64) -> Option<Seen> {
        let waiting = self.waiting.get(&id).map(Seen::from);
        waiting.or_else(|| self.told.0.get(&id).copied())
    }

    /// Whether a finding never told is worth telling.
    fn wanted(&self, finding: &FindingSummary) -> bool {
        is_open(finding.state) && finding.level >= self.options.level
    }

    fn news(&mut self, finding: FindingSummary) {
        let new = match self.seen(finding.id) {
            // Sent before the list was made. The service can also lose the last versions it
            // could not save: an older revision with a later clue is news all the same.
            Some(seen) => {
                seen != Seen::from(&finding)
                    && (finding.revision >= seen.revision || finding.last_at > seen.last_at)
            }
            None => self.wanted(&finding),
        };
        if new {
            self.tell(finding, true);
        }
    }

    /// Writes a finding, unless its share of lines is used up. A high one then waits for room;
    /// another is not remembered either, so that it is told when it changes again or is listed
    /// again. Returns whether it was written.
    fn tell(&mut self, finding: FindingSummary, shared: bool) -> bool {
        // One that waits keeps the share it waits for, whatever it has become.
        let kind = match finding.level {
            _ if self.waiting.contains_key(&finding.id) => HIGH,
            Level::High => HIGH,
            Level::Review => REVIEW,
            Level::Info => INFO,
        };
        // The one that ends the command is always written.
        let ends = self.options.until_finding && self.ends(&finding);
        if shared && !ends && !self.share.take(kind) {
            if kind != HIGH {
                self.omit(finding.id, kind);
                return false;
            }
            // The first stay: whoever makes many more must not push out the one that matters.
            if self.waiting.len() >= REMEMBERED && !self.waiting.contains_key(&finding.id) {
                self.omit(finding.id, HIGH);
                return false;
            }
            self.waiting.insert(finding.id, finding);
            return false;
        }
        self.waiting.remove(&finding.id);
        self.write(finding);
        true
    }

    /// Counts a finding that is not written, unless it was counted already at this level or at
    /// a higher one.
    fn omit(&mut self, id: u64, kind: usize) {
        if self
            .omitted
            .get(&id)
            .is_some_and(|&counted| counted <= kind)
        {
            return;
        }
        if self.omitted.len() < REMEMBERED || self.omitted.contains_key(&id) {
            self.omitted.insert(id, kind);
        }
        self.share.leave_out(kind);
    }

    /// Whether a finding is one that `--until-finding` waits for.
    fn ends(&self, finding: &FindingSummary) -> bool {
        is_open(finding.state) && finding.level >= self.options.level
    }

    fn write(&mut self, finding: FindingSummary) {
        self.found |= self.options.until_finding && self.ends(&finding);
        self.told.remember(&finding);
        self.omitted.remove(&finding.id);
        let line = finding_line(&finding);
        let finding = output::summary(finding);
        self.say(Event::Finding { finding }, line);
    }

    /// Tells the status when what protects the PC changed; counts change with every finding.
    fn status(&mut self, status: Status) {
        let same = self.status.as_ref().is_some_and(|told| {
            told.protecting == status.protecting
                && told.settings == status.settings
                && told.failed_parts == status.failed_parts
        });
        if same {
            return;
        }
        if self.status.is_some() && !self.share.take(OTHER) {
            self.share.leave_out(OTHER);
            return;
        }
        let yes = |on: bool| if on { "yes" } else { "no" };
        let failed: Vec<String> = status
            .failed_parts
            .iter()
            .map(|part| format!("{part:?}"))
            .collect();
        let line = format!(
            "status: protecting {}, observe only {}, parts not working: {}",
            yes(status.protecting),
            yes(status.settings.observe_only),
            if failed.is_empty() {
                "none".to_owned()
            } else {
                failed.join(", ")
            }
        );
        self.status = Some(status.clone());
        let status = output::status(status, None);
        self.say(Event::Status { status }, line);
    }

    fn check_ended(&mut self, check: CheckResult) {
        if !self.share.take(OTHER) {
            self.share.leave_out(OTHER);
            return;
        }
        let line = format!(
            "check ended: {} items examined, {} not examined, at least {} files still to be analyzed",
            check.items_read, check.items_not_read, check.analyses_waiting
        );
        let check = output::check(check);
        self.say(Event::CheckEnded { check }, line);
    }

    /// Starts a new window once the current one is over.
    fn roll(&mut self) {
        let now = self.around.clock.now();
        if now.saturating_duration_since(self.share.since) >= WINDOW {
            self.left_out();
            self.share.since = now;
            self.share.used = [0; 4];
            while !self.waiting.is_empty() && self.share.take(HIGH) {
                self.write_waiting();
            }
        }
    }

    fn write_waiting(&mut self) {
        if let Some((_, finding)) = self.waiting.pop_first() {
            self.write(finding);
        }
    }

    /// Nothing that waits is lost when the command ends.
    fn finish(&mut self) {
        while !self.waiting.is_empty() {
            self.write_waiting();
        }
        self.left_out();
    }

    fn left_out(&mut self) {
        let [high, review, info, other] = std::mem::take(&mut self.share.left);
        if [high, review, info, other] == [0; 4] {
            return;
        }
        let line = format!(
            "left out to keep up: {high} high, {review} review, {info} information, \
             {other} other; see `tripwarden findings`"
        );
        self.say(
            Event::LeftOut {
                high,
                review,
                info,
                other,
            },
            line,
        );
    }

    fn say(&mut self, event: Event, line: String) {
        if self.json {
            self.out.data(&event);
        } else {
            self.out.bytes(Ok(format!("{line}\n").into_bytes()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_so_many_findings_are_remembered() {
        let mut told = Told::default();
        for id in 0..3 * REMEMBERED as u64 {
            told.remember(&FindingSummary {
                id,
                revision: 1,
                state: State::Open,
                level: Level::Info,
                first_at: Timestamp(0),
                last_at: Timestamp(0),
                rules: Vec::new(),
            });
        }
        assert_eq!(told.0.len(), REMEMBERED);
        assert_eq!(
            told.0.first_key_value().map(|(&id, _)| id),
            Some(2 * REMEMBERED as u64)
        );
    }
}
