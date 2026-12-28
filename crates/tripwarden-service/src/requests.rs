//! Answers to what is asked of the service.

use std::io::ErrorKind;

use tripwarden_actions::System;
use tripwarden_core::Timestamp;
use tripwarden_protocol::{
    Caller, ErrorCode, FindingView, FrameError, IgnoreTarget, IgnoredItem, Page, PageLimit,
    Request, Response, Setting, authorize,
};
use tripwarden_store::{Error, State};

use crate::core::{Core, Output, to_store};
use crate::findings::{shown, summary};
use crate::ignore;

impl Core {
    /// Answers a request. `caller` must come from the system, never from who asks. `system` is
    /// used only to run, undo or delete what an administrator asked for, and to measure what is
    /// in quarantine.
    pub fn handle(
        &mut self,
        request: &Request,
        caller: Caller,
        system: &mut impl System,
        now: Timestamp,
    ) -> (Response, Vec<Output>) {
        if let Err(refused) = authorize(request, caller) {
            return (Response::Error(refused.into()), Vec::new());
        }
        let mut out = Vec::new();
        let response = self
            .answer(request, system, now, &mut out)
            .unwrap_or_else(Response::Error);
        self.tell_status(&mut out);
        (response, out)
    }

    fn answer(
        &mut self,
        request: &Request,
        system: &mut impl System,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Response, ErrorCode> {
        match *request {
            Request::Status => return Ok(Response::Status(self.status())),
            Request::SetAside => return Ok(Response::SetAside(self.archive.set_aside())),
            Request::Findings { cursor, limit } => return self.list_findings(cursor, limit),
            Request::Finding { id } => return self.show_finding(id),
            Request::IgnoredItems { cursor, limit } => return self.list_ignored(cursor, limit),
            Request::History { cursor, limit } => return self.list_history(cursor, limit),
            Request::QuarantineList { cursor, limit } => {
                return self.list_quarantine(cursor, limit, system);
            }
            Request::RunActions {
                finding,
                revision,
                ref actions,
            } => return self.run_actions(finding, revision, actions, system, now, out),
            Request::Dismiss { finding, revision } => {
                self.dismiss(finding, revision, now, out)?;
            }
            Request::Undo { run, ref steps } => return self.undo(run, steps, system, now, out),
            Request::RestoreQuarantined { item } => return self.restore(item, system, now, out),
            Request::DeleteQuarantined { item } => self.delete(item, system, now)?,
            Request::Subscribe => {}
            Request::StartCheck => {
                if self.is_checking() {
                    return Err(ErrorCode::Busy);
                }
                self.begin_check();
                out.push(Output::StartCheck);
            }
            Request::StopCheck => {
                if self.is_checking() {
                    out.push(Output::StopCheck);
                }
            }
            Request::AddIgnored {
                finding,
                revision,
                clue,
                target,
            } => self.add_ignored(finding, revision, clue, target, now, out)?,
            Request::RemoveIgnored { item } => self.remove_ignored(item, now, out)?,
            Request::ChangeSetting(setting) => self.change_setting(setting, out)?,
            Request::StopProtection => {
                self.stopping = true;
                out.push(Output::StopProtection);
            }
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

    fn show_finding(&self, id: u64) -> Result<Response, ErrorCode> {
        let stored = self
            .archive
            .finding(id)
            .map_err(|error| code(&error))?
            .ok_or(ErrorCode::NotFound)?;
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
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
        if stored.entry.revision != revision {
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
        if matches!(state, Some(State::Open | State::SetAside))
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
        if stored.entry.revision != revision {
            return Err(ErrorCode::Changed);
        }
        let state = self.findings.state(id).unwrap_or(stored.entry.state);
        if !matches!(state, State::Open | State::SetAside) {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.archive.is_unsaved(id) {
            return Err(ErrorCode::StorageFull);
        }
        self.close_finding(id, State::Dismissed, now, out)?;
        if let Some(files) = self.moved_away().get(&id) {
            self.findings.forget_files(&stored.finding, files);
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
            .set_state(id, state, now)
            .and_then(|_| self.archive.sync())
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
        Error::Full(_) | Error::TooLarge => ErrorCode::StorageFull,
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
