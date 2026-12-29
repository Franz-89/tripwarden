//! Answers to what is asked of the service.

use std::io::ErrorKind;

use tripwarden_core::{Finding, Timestamp};
use tripwarden_protocol::{
    Caller, ErrorCode, FindingView, FrameError, IgnoreTarget, IgnoredItem, NotExamined, Page,
    PageLimit, Request, Response, Setting, Who, authorize,
};
use tripwarden_store::{Error, State};

use crate::core::{Core, Output, to_store};
use crate::findings::{is_closed, shown, summary};
use crate::ignore;
use crate::jobs::Reply;
use crate::shown::Decision;

impl Core {
    /// Answers a request, at once unless something must be done on the PC first: then the answer
    /// comes when the last [`Output::Job`] has ended, or, for a file asked for, with the result
    /// of an [`Output::Analyze`]. `caller` must come from the system, never from who asks.
    pub fn handle(
        &mut self,
        request: &Request,
        who: impl Into<Who>,
        now: Timestamp,
    ) -> (Reply, Vec<Output>) {
        let who = who.into();
        if let Err(refused) = authorize(request, who.caller) {
            return (Reply::Now(Response::Error(refused.into())), Vec::new());
        }
        let mut out = Vec::new();
        let reply = self
            .answer(request, &who, now, &mut out)
            .unwrap_or_else(|code| Reply::Now(Response::Error(code)));
        // Turning the actions off, or stopping, also ends what had not begun.
        self.refuse_waiting(now, &mut out);
        self.tell_status(&mut out);
        self.hand_out(false, &mut out);
        (reply, out)
    }

    /// While something is being done on the PC nothing else is, and nothing is decided about the
    /// finding it is for. Once the service is stopping nothing more is begun.
    fn may_begin(&self, request: &Request) -> Result<(), ErrorCode> {
        let work = self.jobs.work.as_ref();
        match *request {
            Request::RunActions { .. }
            | Request::Undo { .. }
            | Request::RestoreQuarantined { .. }
            | Request::DeleteQuarantined { .. } => {
                if work.is_some() {
                    Err(ErrorCode::ActionRunning)
                } else if self.stopping {
                    Err(ErrorCode::Busy)
                } else {
                    Ok(())
                }
            }
            Request::Dismiss { finding, .. } | Request::AddIgnored { finding, .. }
                if work.is_some_and(|work| self.findings.current(work.finding()) == finding) =>
            {
                Err(ErrorCode::ActionRunning)
            }
            _ => Ok(()),
        }
    }

    fn answer(
        &mut self,
        request: &Request,
        who: &Who,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        self.may_begin(request)?;
        let response = match *request {
            Request::Status => Response::Status(self.status()),
            Request::SetAside => Response::SetAside(self.archive.set_aside()),
            Request::Findings { cursor, limit } => self.list_findings(cursor, limit)?,
            Request::Finding { id } => {
                // Whoever looks at it may act on it: of a program that keeps starting, the last
                // version saved may offer to end a process that is gone.
                self.accept_held(id, now, out);
                self.show_finding(id, who.caller)?
            }
            Request::IgnoredItems { cursor, limit } => self.list_ignored(cursor, limit)?,
            Request::History { cursor, limit } => self.list_history(cursor, limit)?,
            Request::QuarantineList { cursor, limit } => self.list_quarantine(cursor, limit)?,
            Request::RunActions {
                finding,
                revision,
                ref actions,
            } => return self.run_actions(finding, revision, actions, now, out),
            Request::Undo { run, ref steps } => return self.undo(run, steps, now, out),
            Request::RestoreQuarantined { item } => return self.restore(item, now, out),
            Request::DeleteQuarantined { item } => return self.delete(item, now, out),
            Request::Dismiss { finding, revision } => {
                self.dismiss(finding, revision, now, out)?;
                Response::Done
            }
            Request::Subscribe => Response::Done,
            Request::LastCheck => self.checks.last(who),
            Request::StartCheck => match self.checks.ask(who, now) {
                Ok(number) => {
                    self.note_check_start();
                    out.push(Output::StartCheck);
                    Response::CheckStarted { number }
                }
                Err(why_not) => why_not,
            },
            Request::StopCheck => self.stop_check(who, None, out)?,
            Request::StopCheckNumber { number } => self.stop_check(who, Some(number), out)?,
            Request::AddIgnored {
                finding,
                revision,
                clue,
                target,
            } => {
                self.add_ignored(finding, revision, clue, target, now, out)?;
                Response::Done
            }
            Request::RemoveIgnored { item } => {
                self.remove_ignored(item, now, out)?;
                Response::Done
            }
            Request::ChangeSetting(setting) => {
                self.change_setting(setting, out)?;
                Response::Done
            }
            Request::StopProtection => {
                self.stopping = true;
                out.push(Output::StopProtection);
                self.give_up_all(NotExamined::ServiceStopping, out);
                Response::Done
            }
            Request::ScanFile { ref path } => return self.scan_file(path, now, out),
        };
        Ok(Reply::Now(response))
    }

    fn stop_check(
        &mut self,
        who: &Who,
        number: Option<u64>,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        if self.checks.stop(who, number)? {
            out.push(Output::StopCheck);
        }
        Ok(Response::Done)
    }

    fn list_findings(&self, cursor: Option<u64>, limit: PageLimit) -> Result<Response, ErrorCode> {
        let mut unreadable = false;
        let summaries = self
            .archive
            .findings()
            .into_iter()
            .filter(|entry| cursor.is_none_or(|cursor| entry.revision < cursor))
            .filter_map(|entry| match self.archive.finding(entry.id) {
                Ok(found) => {
                    let state = self.findings.state(entry.id).unwrap_or(entry.state);
                    found.map(|stored| summary(&stored.finding, entry.revision, state))
                }
                // One damaged finding must not hide the others.
                Err(Error::Damaged) => None,
                Err(_) => {
                    unreadable = true;
                    None
                }
            });
        let page = Page::fill(summaries, limit, |summary| summary.revision).map_err(unfit)?;
        if unreadable {
            return Err(ErrorCode::Internal);
        }
        Ok(Response::Findings(page))
    }

    fn show_finding(&mut self, id: u64, caller: Caller) -> Result<Response, ErrorCode> {
        let stored = self
            .archive
            .finding(id)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
        // Nothing can be decided about one that is closed, nor by who is not an administrator:
        // any program can ask, and would take the place of what those who decide have read.
        if !is_closed(state) && caller == Caller::Administrator {
            self.note_shown(&stored);
        }
        Ok(Response::Finding(Box::new(FindingView {
            revision: stored.entry.revision,
            state: shown(state),
            finding: stored.finding,
        })))
    }

    fn list_ignored(&self, cursor: Option<u64>, limit: PageLimit) -> Result<Response, ErrorCode> {
        // An empty list would say that nothing is ignored.
        let store = self.archive.store().ok_or(ErrorCode::Internal)?;
        let items = store
            .ignored()
            .iter()
            .rev()
            .filter(|item| cursor.is_none_or(|cursor| item.number < cursor))
            .map(|item| IgnoredItem {
                item: item.number,
                added: item.added,
                entry: item.entry.clone(),
            });
        let page = Page::fill(items, limit, |item| item.item).map_err(unfit)?;
        Ok(Response::IgnoredItems(page))
    }

    fn add_ignored(
        &mut self,
        id: u64,
        revision: u64,
        clue: u32,
        target: IgnoreTarget,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), ErrorCode> {
        let stored = self
            .archive
            .finding(id)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let decision = Decision::Ignore(clue);
        if !self.still_holds(&stored, revision, decision) {
            return Err(ErrorCode::Changed);
        }
        let finding = stored.finding;
        let entry = usize::try_from(clue)
            .ok()
            .and_then(|clue| finding.clues.get(clue))
            .and_then(|clue| ignore::entry(&finding, clue, target))
            .ok_or(ErrorCode::InvalidRequest)?;
        self.archive
            .add_ignored(entry, now)
            .map_err(|error| code(&error))?;
        self.apply_ignored();
        let state = self.findings.state(id);
        if state.is_some_and(|state| !is_closed(state))
            && ignore::covers_all(self.archive.ignored(), &finding)
        {
            // When this fails the item stays, and asking again closes the finding.
            self.set_state(id, State::Ignored, now, out)
                .map_err(|error| code(&error))?;
        }
        Ok(())
    }

    /// Closes a finding without running anything, once that is on the disk.
    fn dismiss(
        &mut self,
        id: u64,
        revision: u64,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), ErrorCode> {
        let stored = self
            .archive
            .finding(id)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let decision = Decision::Dismiss;
        if !self.still_holds(&stored, revision, decision) {
            return Err(ErrorCode::Changed);
        }
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
        if is_closed(state) {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.archive.is_unsaved(id) {
            return Err(ErrorCode::StorageFull);
        }
        self.close_seen(&stored.finding, State::Dismissed, now, out)?;
        self.forget_moved(id);
        Ok(())
    }

    /// Closes a finding of which the user has seen this version. What waits may name a process that
    /// is not in it, with a command line that is not either: it opens the finding again at once,
    /// because nobody has decided about that.
    pub(crate) fn close_seen(
        &mut self,
        seen: &Finding,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), ErrorCode> {
        let unseen = self.pace.hides_a_line(seen.id, seen);
        self.close_finding(seen.id, state, now, out)?;
        if unseen {
            self.accept_held(seen.id, now, out);
        }
        Ok(())
    }

    /// Closes a finding the user has decided about. Nothing is told or forgotten before it is
    /// on the disk: if it cannot be, the finding stays as it is, also in memory, from which it is
    /// saved again.
    pub(crate) fn close_finding(
        &mut self,
        id: u64,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), ErrorCode> {
        self.archive
            .close(id, state, now)
            .map_err(|error| code(&error))?;
        self.note_state(id, state, now, out);
        Ok(())
    }

    /// The findings closed by the item are open again before it goes: if something fails in
    /// between, asking again completes the work.
    fn remove_ignored(
        &mut self,
        number: u64,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), ErrorCode> {
        let store = self.archive.store().ok_or(ErrorCode::Internal)?;
        let mut left = store.ignored().to_vec();
        let position = left.iter().position(|item| item.number == number);
        left.remove(position.ok_or(ErrorCode::NotFound)?);
        for id in self.findings.in_state(State::Ignored) {
            let Ok(Some(stored)) = self.archive.finding(id) else {
                continue;
            };
            if !ignore::covers_all(&left, &stored.finding) {
                self.set_state(id, State::Open, now, out)
                    .map_err(|error| code(&error))?;
            }
        }
        self.archive
            .remove_ignored(number)
            .map_err(|error| code(&error))?;
        self.apply_ignored();
        Ok(())
    }

    fn change_setting(&mut self, setting: Setting, out: &mut Vec<Output>) -> Result<(), ErrorCode> {
        let mut settings = self.settings;
        match setting {
            Setting::ObserveOnly(on) => settings.observe_only = on,
            Setting::FullScriptLogging(on) => settings.full_script_logging = on,
            Setting::HashLists(on) => settings.hash_lists = on,
            Setting::YaraRules(on) => settings.yara_rules = on,
        }
        // Written also when nothing changes: "done" promises that a restart will not change it.
        self.archive
            .save_settings(to_store(settings))
            .map_err(|error| code(&error))?;
        if settings != self.settings {
            self.settings = settings;
            out.push(Output::SettingsChanged(settings));
        }
        Ok(())
    }
}

/// Why a list could not be answered.
pub(crate) fn unfit(error: FrameError) -> ErrorCode {
    match error {
        FrameError::TooLarge => ErrorCode::TooLarge,
        _ => ErrorCode::Internal,
    }
}

pub(crate) fn code(error: &Error) -> ErrorCode {
    match error {
        // Most likely there is no room for the converted copy.
        Error::Full(_) | Error::TooLarge | Error::NotConverted => ErrorCode::StorageFull,
        Error::Io(error)
            if matches!(
                error.kind(),
                ErrorKind::StorageFull | ErrorKind::QuotaExceeded | ErrorKind::WriteZero
            ) =>
        {
            ErrorCode::StorageFull
        }
        _ => ErrorCode::Internal,
    }
}
