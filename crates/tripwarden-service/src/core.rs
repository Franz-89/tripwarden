//! The one structure that the service runs.

use std::cmp::Reverse;
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::path::PathBuf;

use tripwarden_actions::plan;
use tripwarden_core::{
    Engine, Event, EventKind, FileAnalysis, Finding, Level, Timestamp, UserScope, WinPath,
};
use tripwarden_protocol::{News, NotExamined, Part, Response, Settings, Status};
use tripwarden_rules::{Config, RulesEngine, SystemFolders};
use tripwarden_store::{Error, FindingEntry, Inventory, Place, Problem, State};

use crate::analysis::Analyses;
use crate::archive::Archive;
use crate::check::Checks;
use crate::findings::Findings;
use crate::flood::{FLOOD, Flood};
use crate::inventory;
use crate::jobs::{Job, Jobs};
use crate::notify::Notifier;
use crate::pace::Pace;
use crate::scan::Scans;
use crate::shown::Shown;

/// How the service behaves until the user changes it.
const DEFAULTS: Settings = Settings {
    observe_only: true,
    full_script_logging: false,
    hash_lists: false,
    yara_rules: true,
};

/// Findings read again in one second at most, and how long they may be together, to ask for the
/// files that found no place in the queue.
const READ_AGAIN: usize = 100;
const READ_BYTES: usize = 4 << 20;

/// In the order in which the status lists them.
const PARTS: [Part; 5] = [
    Part::Collector,
    Part::Analyzer,
    Part::HashLists,
    Part::YaraRules,
    Part::Store,
];

/// What the core must know about the PC.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// The folder of the store: it must exist, and only the service may write in it.
    pub dir: PathBuf,
    pub folders: SystemFolders,
    /// Programs that never join the programs they start, in addition to the built-in ones.
    pub separators: Vec<WinPath>,
}

/// Why the core cannot work at all. A store that cannot be read is not among the reasons:
/// protection goes on without it, and the status says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Without the Windows folder, system files could not be told apart.
    InvalidWindowsFolder,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWindowsFolder => {
                f.write_str("the Windows folder must be an absolute folder on a drive")
            }
        }
    }
}

impl std::error::Error for OpenError {}

/// One reading that the core asked for: give it back to [`Core::analyzed`] with its result.
///
/// The default stands for no reading of this run: its result answers nobody.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reading {
    /// No two readings have the same.
    pub(crate) number: u64,
    /// Somebody asked for this file: what has nothing in it then stays out of the rules.
    pub(crate) requested: bool,
    /// The file was looked up in a list of known malware.
    pub(crate) hash_lists: bool,
}

impl Reading {
    /// Somebody asked for this file with a [`Request::ScanFile`]. The path does not tell: the
    /// same file may be read for a finding while a request for it waits its turn.
    ///
    /// [`Request::ScanFile`]: tripwarden_protocol::Request::ScanFile
    pub fn requested(&self) -> bool {
        self.requested
    }

    /// Says that a list of known malware was there and this file was looked up in it. Without
    /// this the answer does not claim that the lists were consulted: no list may have arrived
    /// yet, or the file may not have been read for its digest.
    #[must_use]
    pub fn with_hash_lists(self) -> Self {
        Self {
            hash_lists: true,
            ..self
        }
    }
}

/// Something to be done outside the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// For every subscriber.
    News(News),
    /// Show a notification: the finding is new, or has risen to this level. Never for `Info`.
    Notify {
        finding: u64,
        level: Level,
        /// Other findings of this level held back since the last notification.
        more: u32,
    },
    /// Analyse a file and give the result to [`Core::analyzed`] with this `reading`, also when
    /// it could not be analysed: the next file is asked for only then.
    Analyze { path: WinPath, reading: Reading },
    /// Do this on the PC and give the result to [`Core::job_done`]. There is only one at a time.
    Job(Job),
    /// The answer to a request that had to wait, for its jobs or for a file to be read: see
    /// [`Reply::Later`]. Who asked may be gone.
    ///
    /// [`Reply::Later`]: crate::Reply::Later
    Answer { request: u64, response: Response },
    /// Begin a full check of the PC and follow it with [`Core::check`]; when it cannot begin,
    /// say that it stopped.
    StartCheck,
    /// End the check under way, then say that it stopped.
    StopCheck,
    /// End the service.
    StopProtection,
    /// Apply these settings.
    SettingsChanged(Settings),
}

/// How a full check of the PC is going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckProgress {
    /// It started, or went on.
    Running { done: u32, total: u32 },
    /// Everything was read.
    Complete,
    /// It ended before reading everything.
    Stopped,
    /// The service is stopping and leaves it.
    ServiceStopping,
}

/// Joins rules, store and messages. It has no clock, thread or network of its own: the time
/// comes from the caller, and what must be done outside is returned as a list of [`Output`].
pub struct Core {
    pub(crate) engine: RulesEngine,
    pub(crate) archive: Archive,
    pub(crate) findings: Findings,
    pub(crate) inventory: inventory::Inventory,
    pub(crate) notifier: Notifier,
    pub(crate) flood: Flood,
    pub(crate) analyses: Analyses,
    pub(crate) scans: Scans,
    pub(crate) jobs: Jobs,
    pub(crate) pace: Pace,
    pub(crate) shown: Shown,
    pub(crate) settings: Settings,
    /// The Windows folder, whose content no action touches.
    pub(crate) windows: String,
    /// The end of the service was asked for.
    pub(crate) stopping: bool,
    /// Parts that the caller says have failed.
    failed: Vec<Part>,
    lost: u64,
    /// Of the lost events, those that the reading under way makes up for.
    lost_before: u64,
    pub(crate) checks: Checks,
    /// The status last told.
    told: Status,
}

impl Core {
    pub fn open(config: CoreConfig, now: Timestamp) -> Result<(Self, Vec<Output>), OpenError> {
        // The folder is used for the first action, when it is too late to find it wrong.
        let nothing = Finding {
            id: 0,
            level: Level::Info,
            clues: Vec::new(),
            programs: Vec::new(),
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        };
        plan(&nothing, &[], &config.folders.windows)
            .map_err(|_| OpenError::InvalidWindowsFolder)?;

        let archive = Archive::open(config.dir, now);
        let windows = config.folders.windows.clone();
        let engine = RulesEngine::new(Config {
            folders: config.folders,
            separators: config.separators,
            ignored: Vec::new(),
            first_id: archive.first_id(),
        });
        let mut core = Self {
            engine,
            archive,
            findings: Findings::default(),
            inventory: inventory::Inventory::default(),
            notifier: Notifier::default(),
            flood: Flood::default(),
            analyses: Analyses::default(),
            scans: Scans::default(),
            jobs: Jobs::default(),
            pace: Pace::default(),
            shown: Shown::default(),
            settings: DEFAULTS,
            windows,
            stopping: false,
            failed: Vec::new(),
            lost: 0,
            lost_before: 0,
            checks: Checks::default(),
            told: Status {
                protecting: true,
                check_running: false,
                open_review: 0,
                open_high: 0,
                lost_events: 0,
                failed_parts: Vec::new(),
                settings: DEFAULTS,
            },
        };
        core.load();
        core.resume();
        core.recover_undos(now, &mut Vec::new());
        core.told = core.status();
        let outputs = vec![Output::SettingsChanged(core.settings)];
        Ok((core, outputs))
    }

    /// Takes from the store what earlier runs left.
    fn load(&mut self) {
        let Some(store) = self.archive.store() else {
            return;
        };
        let entries = self.archive.findings();
        let dismissed = |entry: &FindingEntry| entry.state == State::Dismissed;
        let moved = if entries.iter().any(dismissed) {
            self.archive.moved_files()
        } else {
            Vec::new()
        };
        for entry in entries {
            let earlier = entry.id < self.archive.first_id();
            if !earlier || entry.state == State::Superseded || self.findings.has(entry.id) {
                continue;
            }
            // A damaged one stays in the store and is compared with nothing.
            if let Ok(Some(stored)) = self.archive.finding(entry.id) {
                self.findings
                    .add_earlier(&stored.finding, entry.state, entry.changed);
                self.findings.forget_moved(entry.id, entry.revision, &moved);
                if matches!(entry.state, State::Open | State::SetAside) {
                    self.analyses.want_after_restart(&stored.finding);
                }
                for &old in &stored.finding.supersedes {
                    self.findings.joined(old, entry.id);
                }
            }
        }
        self.inventory.load(store.inventory().unwrap_or_default());
        self.settings = store.settings().map_or(DEFAULTS, from_store);
        self.apply_ignored();
        self.measure_all();
    }

    /// Makes a store just opened again say what everyone was told: a line that was refused, and
    /// could not be taken back, may be there.
    fn write_known_states(&mut self, now: Timestamp) {
        for entry in self.archive.findings() {
            if let Some(state) = self.findings.state(entry.id)
                && state != entry.state
                && state != State::Superseded
                && !self.archive.is_unsaved(entry.id)
                && self.archive.set_state(entry.id, state, now).is_err()
            {
                return;
            }
        }
    }

    /// Goes on with what an earlier run left half said: notifications not sent, and a flood.
    fn resume(&mut self) {
        for (id, level) in self.archive.untold() {
            if matches!(self.findings.state(id), Some(State::Open | State::SetAside)) {
                self.notifier.wait(id, level);
            }
        }
        let set_aside = self.archive.findings().into_iter();
        let set_aside = set_aside.filter(|entry| entry.state == State::SetAside);
        let said = self.archive.finding(FLOOD).ok().flatten();
        self.flood.load(
            set_aside.map(|entry| entry.changed).collect(),
            said.as_ref().map(|stored| &stored.finding),
        );
    }

    /// Sends a notification, and remembers that it was sent. The finding it names may have been
    /// removed while it waited: the one about the flood takes its place.
    pub(crate) fn notify(&mut self, told: Option<Output>, out: &mut Vec<Output>) {
        let Some(mut told) = told else { return };
        if let Output::Notify { finding, level, .. } = &mut told {
            if !self.archive.has(*finding) && self.archive.has(FLOOD) {
                *finding = FLOOD;
            }
            self.archive.told(*level);
        }
        out.push(told);
    }

    /// Makes the rules follow the list of ignored items.
    pub(crate) fn apply_ignored(&mut self) {
        let ignored = self.archive.ignored().iter();
        self.engine
            .set_ignored(ignored.map(|item| item.entry.clone()).collect());
    }

    /// The autostart entries and exclusions known so far, for a collector that can tell by
    /// itself what changed since. `None` until everything has been listed once.
    pub fn inventory(&self) -> Option<Inventory> {
        self.inventory.content()
    }

    /// The collector has declared everything that exists when it started. Until then an
    /// interruption leaves no inventory: a partial one would make the rest look added later.
    pub fn inventory_read(&mut self) {
        self.inventory.is_whole();
    }

    /// Every setting of this place for this user has just been given to
    /// [`observe`](Self::observe): what an earlier listing held and this one lacks is gone, and
    /// from now on what appears as present was added. Not to be called when they could not all
    /// be read, as for a user signed out. `hosts` is of the whole PC.
    ///
    /// ```ignore
    /// core.places_listed(Place::Proxies, &UserScope::User(sid));
    /// ```
    pub fn places_listed(&mut self, place: Place, scope: &UserScope) {
        self.inventory.places_listed(place, scope);
    }

    /// Takes an event of the collector.
    pub fn observe(&mut self, event: &Event, now: Timestamp) -> Vec<Output> {
        let mut out = Vec::new();
        match &event.kind {
            EventKind::FileAnalysis { analysis } => {
                self.take_analysis(event.at, analysis.clone(), now, &mut out);
            }
            EventKind::EventsLost { count } => {
                self.lost = self.lost.saturating_add(*count);
                self.apply(event, now, &mut out);
            }
            _ => {
                if let EventKind::DefenderState {
                    enabled,
                    replaced_by_other,
                    ..
                } = event.kind
                    && self
                        .inventory
                        .defender_turned_off(enabled, replaced_by_other)
                {
                    self.findings.defender_turned_off();
                }
                let translated = self.inventory.observe(event);
                self.apply(translated.as_ref().unwrap_or(event), now, &mut out);
            }
        }
        self.ask_for_analysis(now, &mut out);
        out
    }

    /// Takes the result of an analysis: of the [`Output::Analyze`] that came with `reading`, or
    /// of none with [`Reading::default`].
    ///
    /// Only the reading that is waited for answers requests. A result of another one, late or
    /// read once more, answers nobody: it goes to the rules all the same, except that of a
    /// requested file with nothing in it.
    pub fn analyzed(
        &mut self,
        analysis: FileAnalysis,
        reading: Reading,
        now: Timestamp,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        match self.scans.take(reading, &analysis.path) {
            Some(requests) => {
                self.take_requested(requests, analysis, reading.hash_lists, now, &mut out);
            }
            // Late, or read once more: nobody waits, but what is found is still true.
            None if reading.requested => {
                self.take_requested(Vec::new(), analysis, reading.hash_lists, now, &mut out);
            }
            None => self.take_analysis(now, analysis, now, &mut out),
        }
        self.ask_for_analysis(now, &mut out);
        out
    }

    pub(crate) fn take_analysis(
        &mut self,
        at: Timestamp,
        analysis: FileAnalysis,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) {
        let copies = self.analyses.answer(&analysis);
        for analysis in std::iter::once(analysis).chain(copies) {
            let kind = EventKind::FileAnalysis { analysis };
            self.apply(&Event { at, kind }, now, out);
        }
    }

    /// Gives an event to the rules, then the results already known for the files they found.
    fn apply(&mut self, event: &Event, now: Timestamp, out: &mut Vec<Output>) {
        let mut results = Vec::new();
        for finding in self.engine.observe(event) {
            results.extend(self.accept(finding, now, out));
        }
        self.give(results, event.at, now, out);
    }

    /// Gives to the rules the results known for some files, and for those of the findings that
    /// come of it.
    pub(crate) fn give(
        &mut self,
        results: Vec<FileAnalysis>,
        at: Timestamp,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) {
        let mut results = VecDeque::from(results);
        // Each path once, so this ends; two that the rules take for one may differ in content.
        let mut given = HashSet::new();
        while let Some(analysis) = results.pop_front() {
            if !given.insert(analysis.path.text.clone()) {
                continue;
            }
            let kind = EventKind::FileAnalysis { analysis };
            for finding in self.engine.observe(&Event { at, kind }) {
                results.extend(self.accept(finding, now, out));
            }
        }
    }

    /// Reads again the findings with files that found no place in the queue, now that there is
    /// room: the open ones first, then those of the highest level.
    fn ask_again(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        if !self.analyses.has_room() {
            return;
        }
        if self.analyses.take_lost_shared() {
            for state in [State::Open, State::SetAside] {
                for id in self.findings.in_state(state) {
                    self.analyses.read_again(id);
                }
            }
        }
        let mut waiting = Vec::new();
        let mut closed = Vec::new();
        for (id, order) in self.analyses.left_out() {
            match self.findings.standing(id) {
                Some((state @ (State::Open | State::SetAside), level)) => {
                    waiting.push(Reverse((state == State::Open, level, order, id)));
                }
                _ => closed.push(id),
            }
        }
        for id in closed {
            self.analyses.forget(id);
        }
        waiting.sort_unstable();
        let mut bytes = 0;
        for Reverse((.., id)) in waiting.into_iter().take(READ_AGAIN) {
            if bytes > READ_BYTES || self.analyses.is_filled() {
                break;
            }
            bytes += self.archive.size_of(id);
            let Ok(Some(stored)) = self.archive.finding(id) else {
                self.analyses.forget(id);
                continue;
            };
            let results = self.analyses.want_again(&stored.finding);
            self.give(results, now, now, out);
        }
    }

    /// Hands out one file at a time: requested ones go first, but never two in a row while files
    /// of findings wait.
    pub(crate) fn ask_for_analysis(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        let free = !self.analyses.stopped && !self.analyses.is_running();
        let requested = free && self.scans.takes_turn(self.analyses.has_waiting());
        // One not handed out after all is never used again, which does no harm.
        let number = self.jobs.number();
        let path = if requested {
            self.scans.next(number, now)
        } else {
            let path = self.analyses.next(now, self.scans.is_reading());
            if path.is_some() {
                self.scans.gave_way();
            }
            path
        };
        if let Some(path) = path {
            let reading = Reading {
                number,
                requested,
                hash_lists: false,
            };
            out.push(Output::Analyze { path, reading });
        }
    }

    /// A part of the service stopped working, or works again.
    pub fn part_failed(&mut self, part: Part, failed: bool) -> Vec<Output> {
        self.failed.retain(|&other| other != part);
        if failed {
            self.failed.push(part);
        }
        if part == Part::Analyzer {
            self.analyses.stopped = failed;
        }
        let mut out = Vec::new();
        if part == Part::Analyzer && failed {
            self.give_up_all(NotExamined::AnalyzerStopped, &mut out);
        }
        self.tell_status(&mut out);
        out
    }

    /// The service is being stopped from outside, as [`Request::StopProtection`] does: no further
    /// step is begun. The job under way can still be given its result, or be said to be lost.
    /// Who waits for a file is answered.
    ///
    /// [`Request::StopProtection`]: tripwarden_protocol::Request::StopProtection
    pub fn stop(&mut self, now: Timestamp) -> Vec<Output> {
        let mut out = Vec::new();
        self.stopping = true;
        self.accept_due(true, now, &mut out);
        self.refuse_waiting(now, &mut out);
        self.give_up_all(NotExamined::ServiceStopping, &mut out);
        self.tell_status(&mut out);
        out
    }

    /// Events were lost before they could be observed.
    pub fn lost(&mut self, events: u64) -> Vec<Output> {
        self.lost = self.lost.saturating_add(events);
        Vec::new()
    }

    /// Follows a full check of the PC.
    /// How the check of the latest [`Output::StartCheck`] is going. Nothing in the progress says
    /// which check it is about: the caller must not give that of an earlier one.
    pub fn check(&mut self, progress: CheckProgress) -> Vec<Output> {
        let mut out = Vec::new();
        if self.checks.is_late(progress) {
            return out;
        }
        if let CheckProgress::Running { done, total } = progress {
            if self.checks.found_running() {
                self.note_check_start();
            }
            if self.checks.advance(done, total) {
                out.push(Output::News(News::CheckProgress { done, total }));
            }
        } else if let Some(result) = self.checks.end(progress, self.analyses.queued()) {
            // What was lost while it read may be about what it had read already.
            if progress == CheckProgress::Complete {
                self.lost = self.lost.saturating_sub(self.lost_before);
            }
            out.push(Output::News(News::CheckEnded(result)));
        }
        self.tell_status(&mut out);
        out
    }

    /// The events lost so far are made up for if the check that begins now reads everything.
    pub(crate) fn note_check_start(&mut self) {
        self.lost_before = self.lost;
    }

    /// What does not depend on events; to be called about once a second.
    pub fn tick(&mut self, now: Timestamp) -> Vec<Output> {
        let mut out = Vec::new();
        for told in self.notifier.tick(now) {
            self.notify(Some(told), &mut out);
        }
        if self.archive.is_due(now) {
            let reopened = self.archive.recover(now);
            self.let_go(now, &mut out);
            if reopened {
                let before = self.settings;
                self.load();
                self.write_known_states(now);
                // Not while one is under way: that one is not half done yet.
                if self.jobs.work.is_none() {
                    self.recover_undos(now, &mut out);
                }
                self.inventory.save_again();
                if self.settings != before {
                    out.push(Output::SettingsChanged(self.settings));
                }
            }
            self.save_waiting(now, &mut out);
        }
        self.accept_due(false, now, &mut out);
        self.drop_warnings(now, &mut out);
        self.tell_of_flood(now, &mut out);
        if self.checks.is_overdue(now)
            && let Some(result) = self
                .checks
                .end(CheckProgress::Stopped, self.analyses.queued())
        {
            out.push(Output::News(News::CheckEnded(result)));
            out.push(Output::StopCheck);
        }
        if self.inventory.is_due(now) {
            self.save_inventory(now);
        }
        self.archive.flush();
        self.ask_again(now, &mut out);
        let expired = self.scans.expired(now);
        self.give_up(expired, NotExamined::GaveUp, &mut out);
        self.ask_for_analysis(now, &mut out);
        self.tell_status(&mut out);
        self.hand_out(true, &mut out);
        out
    }

    fn save_inventory(&mut self, now: Timestamp) {
        if let Some(content) = self.inventory.content() {
            let places = !content.places.is_empty();
            let mut result = self.archive.save_inventory(content);
            // They must not keep the autostart entries from being saved: without them nothing
            // is told as added until they are listed again.
            if places && matches!(result, Err(Error::TooLarge)) {
                let content = self.inventory.content().map(|content| Inventory {
                    places: Vec::new(),
                    ..content
                });
                result = self.archive.save_inventory(content.unwrap_or_default());
            }
            // Too large: it would fail in the same way until it changes.
            let again = !matches!(result, Ok(()) | Err(Error::TooLarge));
            self.inventory.saved(now, again);
        }
    }

    /// Damage found in the store and repaired, for the log of the service.
    pub fn take_problems(&mut self) -> Vec<Problem> {
        self.archive.take_problems()
    }

    /// Saves what is still in memory; `false` when something could not be saved.
    ///
    /// If a job has not come back, its step is on the disk as half done: the next start finds it
    /// so, and repeats nothing. Who asked for it gets no answer.
    pub fn close(mut self, now: Timestamp) -> bool {
        self.accept_due(true, now, &mut Vec::new());
        self.save_waiting(now, &mut Vec::new());
        if self.inventory.is_unsaved() {
            self.save_inventory(now);
        }
        self.archive.flush() && !self.archive.is_failing()
    }

    pub(crate) fn status(&self) -> Status {
        let is_failed = |part: &Part| {
            self.failed.contains(part) || (*part == Part::Store && self.archive.is_failing())
        };
        let (open_review, open_high) = self.findings.open();
        Status {
            protecting: !self.stopping && !self.failed.contains(&Part::Collector),
            check_running: self.checks.is_running(),
            open_review,
            open_high,
            lost_events: self.lost,
            failed_parts: PARTS.into_iter().filter(is_failed).collect(),
            settings: self.settings,
        }
    }

    pub(crate) fn tell_status(&mut self, out: &mut Vec<Output>) {
        let status = self.status();
        if status != self.told {
            self.told = status.clone();
            out.push(Output::News(News::Status(status)));
        }
    }
}

fn from_store(settings: tripwarden_store::Settings) -> Settings {
    let tripwarden_store::Settings {
        observe_only,
        full_script_logging,
        hash_lists,
        yara_rules,
    } = settings;
    Settings {
        observe_only,
        full_script_logging,
        hash_lists,
        yara_rules,
    }
}

pub(crate) fn to_store(settings: Settings) -> tripwarden_store::Settings {
    let Settings {
        observe_only,
        full_script_logging,
        hash_lists,
        yara_rules,
    } = settings;
    tripwarden_store::Settings {
        observe_only,
        full_script_logging,
        hash_lists,
        yara_rules,
    }
}
