//! What the interface is shown.

use serde::{Deserialize, Serialize};
use tripwarden_core::{Action, Finding, IgnoreEntry, Level, RuleId, Sha256, Timestamp, WinPath};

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
