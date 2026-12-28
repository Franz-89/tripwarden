//! What the interface is shown.

use serde::{Deserialize, Serialize};
use tripwarden_core::{
    Action, Finding, IgnoreEntry, KnownMalware, Level, RuleId, Sha256, Signature, Timestamp,
    WinPath, YaraMatch,
};

/// Where a finding stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Resolved,
    Ignored,
    /// Merged into a later finding.
    Superseded,
    /// Closed by the service for lack of room: the user has decided nothing about it. Something
    /// new about it opens it again. [`Request::SetAside`](crate::Request::SetAside) counts them.
    SetAside,
    /// Closed by an administrator without running any action: what it was about may still be
    /// there. Something new about it opens it again.
    Dismissed,
}

/// One line of the list of findings; everything in it is small and bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSummary {
    pub id: u64,
    pub revision: u64,
    pub state: State,
    pub level: Level,
    pub first_at: Timestamp,
    pub last_at: Timestamp,
    /// Each rule once.
    pub rules: Vec<RuleId>,
}

/// One finding in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingView {
    pub revision: u64,
    pub state: State,
    pub finding: Finding,
}

/// Why an action, or its undoing, did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    AlreadyGone,
    Changed,
    Refused,
    /// A link among the folders of its path leads elsewhere, and none is followed.
    Redirected,
    Managed,
    NotAllowed,
    Other(i32),
}

/// How an action ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    AlreadyGone,
    Failed(Failure),
}

/// One action of a run. The data needed to undo it stays in the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub action: Action,
    /// `None` when not known: still running, or interrupted halfway.
    pub outcome: Option<Outcome>,
    pub can_undo: bool,
    pub undone: bool,
}

/// The actions run together on a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub run: u64,
    pub finding: u64,
    pub at: Timestamp,
    pub steps: Vec<Step>,
}

/// How undoing one step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoResult {
    /// Position in [`Run::steps`].
    pub step: u32,
    /// `None` when the step was undone.
    pub failed: Option<Failure>,
}

/// Something the user asked not to be told about again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredItem {
    pub item: u64,
    pub added: Timestamp,
    pub entry: IgnoreEntry,
}

/// A file held in quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    pub item: u64,
    pub at: Timestamp,
    pub finding: u64,
    /// Where the file was.
    pub path: WinPath,
    pub sha256: Sha256,
    pub size: u64,
}

/// The settings that the service keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub observe_only: bool,
    pub full_script_logging: bool,
    pub hash_lists: bool,
    pub yara_rules: bool,
}

/// A part of the service that can fail on its own without stopping the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Collector,
    Analyzer,
    HashLists,
    YaraRules,
    Store,
}

/// Who asked for a check, as far as a client is told: never which user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Starter {
    User,
    Administrator,
    /// The service began it by itself.
    Service,
}

/// Who ended a check before its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoppedBy {
    /// The user who had asked for it.
    Author,
    /// An administrator who is not that user.
    Administrator,
}

/// How a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// Everything was listed and every file tried; some may still not have been read, as
    /// [`CheckResult::items_not_read`] tells.
    Complete,
    Stopped(StoppedBy),
    /// It ended by itself without reading everything: a part of the PC could not be listed, or
    /// the service could not go on with it.
    Incomplete,
    /// The service stopped while it was under way.
    ServiceStopping,
}

/// A check that ended. It says nothing about the PC being clean: the findings do that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Unique until the service restarts.
    pub number: u64,
    pub by: Starter,
    pub outcome: CheckOutcome,
    pub items_read: u32,
    /// Of the items found, those that could not be read or were not reached. When the check
    /// ended before listing everything, both counts are 0.
    pub items_not_read: u32,
    /// Files in the queue of the analyzer when it ended, whatever had asked for them: while there
    /// are some, a finding can still appear or rise. A least number: the queue has a limit, and
    /// of the files that found no place only the findings that want them are remembered, not how
    /// many they are. Say "at least" to the user.
    pub analyses_waiting: u32,
}

/// The state of the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub protecting: bool,
    pub check_running: bool,
    pub open_review: u32,
    pub open_high: u32,
    /// Events that arrived too fast to be examined.
    pub lost_events: u64,
    pub failed_parts: Vec<Part>,
    pub settings: Settings,
}

/// What reading one file on request found.
///
/// Nothing found does not mean that the file is safe: it says only that it matched none of the
/// sources that were used. Defender is asked too, but only a threat that it names is told, as
/// [`known`](Self::known): its silence says nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// The path the file was read by, when it is not the one asked for: Windows gives a file a
    /// second, short name, and the service reads it by the long one. See
    /// [`Response::read_from`](crate::Response::read_from).
    pub read_path: Option<String>,
    /// `None` when the file could not be read whole.
    pub sha256: Option<Sha256>,
    /// Known only for a file that a finding is about and that was examined for it.
    pub signature: Option<Signature>,
    /// Known malware, and who says so. Also with [`not_examined`](Self::not_examined) set.
    pub known: Option<KnownMalware>,
    /// The YARA rules that the file matches.
    pub yara: Vec<YaraMatch>,
    /// Why the file was not examined in full.
    pub not_examined: Option<NotExamined>,
    /// A list of known malware was there and this file was looked up in it. `false` also when
    /// that is not known: it never says that the lists were consulted when they may not have
    /// been.
    pub hash_lists: bool,
    /// This file was compared with the YARA rules, to the end.
    pub yara_rules: bool,
    /// The finding about this file, when there is something to report about it.
    pub finding: Option<u64>,
}

/// Why a file that was asked for was not examined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotExamined {
    /// The analysis says why in a sentence of the service: the file is gone, too large, held by
    /// another program or unreadable, or the rules could not be applied to it.
    Failed {
        reason: String,
    },
    /// The analyzer does not work.
    AnalyzerStopped,
    /// No result came in the time the service waits for one.
    GaveUp,
    ServiceStopping,
}
