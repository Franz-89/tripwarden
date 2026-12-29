//! What callers put in and get back.

use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU64;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use tripwarden_core::{
    Action, AutostartEntry, ExclusionKind, Finding, IgnoreEntry, Timestamp, WinPath,
};

/// Where a finding stands. Only open findings are never removed to make room; those set aside go
/// after the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Resolved,
    Ignored,
    /// Merged into a later finding.
    Superseded,
    /// Closed to make room, without the user having decided anything.
    SetAside,
    /// Closed by the user without running any action. What it was about may still be there.
    Dismissed,
}

/// A finding in the list, without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingEntry {
    pub id: u64,
    /// Changes with every change of the finding or of its state, and never comes back.
    pub revision: u64,
    pub state: State,
    pub changed: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFinding {
    pub entry: FindingEntry,
    pub finding: Finding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ignored {
    /// Names this item when it is removed.
    pub number: u64,
    pub added: Timestamp,
    pub entry: IgnoreEntry,
}

/// The last known autostart entries and Defender exclusions, and state of Defender.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub autostarts: Vec<AutostartEntry>,
    pub exclusions: Vec<(ExclusionKind, String)>,
    /// Defender was on when last heard of: finding it off again means it was turned off since.
    #[serde(default)]
    pub defender_on: bool,
    /// What was listed of the places of each user. A store of an earlier version has none, and
    /// an earlier version drops it, so nothing is then told as added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<PlaceItems>,
}

/// The settings of one of these places are listed one user at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Extensions,
    Proxies,
    Hosts,
    Shortcuts,
}

/// What one listing of a place held. Only digests: enough to tell what is new.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceItems {
    pub place: Place,
    /// A digest of the identifier of the user; `None` for the whole PC.
    pub user: Option<u64>,
    /// A digest of what names each setting, and one of what it says.
    pub items: Vec<(u64, u64)>,
}

/// How the user wants the service to behave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub observe_only: bool,
    pub full_script_logging: bool,
    pub hash_lists: bool,
    pub yara_rules: bool,
}

/// Something that happened to one step of a run of actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionEntry {
    /// From [`Store::start_run`](crate::Store::start_run).
    pub run: u64,
    pub step: u32,
    pub finding: u64,
    pub action: Action,
    pub at: Timestamp,
    pub event: StepEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepEvent {
    /// Recorded before anything is changed, with what is needed to undo the change: `None`
    /// when the action cannot be undone. When a step is started again, the data of the first
    /// time is the one that describes the original state.
    Started {
        #[serde(with = "hex")]
        undo: Option<Vec<u8>>,
    },
    Finished(Outcome),
    UndoStarted,
    UndoFinished(Result<(), Failure>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    AlreadyGone,
    Failed(Failure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    AlreadyGone,
    Changed,
    Refused,
    Redirected,
    Managed,
    NotAllowed,
    Other(i32),
}

/// A step of the history, without its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepEntry {
    pub run: u64,
    pub step: u32,
    pub finding: u64,
    /// When its latest entry was recorded.
    pub at: Timestamp,
    /// It holds undo data that may still be needed: the change was made, or may have been made
    /// in part, and has not been undone.
    pub undoable: bool,
    /// An undo, or the deletion of what it kept, began and nothing was recorded of its end.
    pub half_undone: bool,
}

/// A file that an action put in quarantine, or may have, and that was not put back since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MovedFile {
    /// The [`path_digest`] of where it was.
    pub file: NonZeroU64,
    pub at: Timestamp,
    pub run: u64,
    pub finding: u64,
}

/// Drawn once for each process: with a known key, whoever chooses the paths finds two with the
/// same digest in minutes.
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Stands for a path in memory, until the process ends: never save it, and make nothing depend on
/// its value or on the order of two of them.
pub fn path_digest(path: &WinPath) -> NonZeroU64 {
    NonZeroU64::new(KEY.hash_one(path)).unwrap_or(NonZeroU64::MIN)
}

/// Bytes as hexadecimal text: a list of numbers would be twice as long.
mod hex {
    use std::fmt::Write;

    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        bytes
            .as_ref()
            .map(|bytes| {
                let mut text = String::with_capacity(bytes.len() * 2);
                for byte in bytes {
                    // Writing to a string cannot fail.
                    let _ = write!(text, "{byte:02x}");
                }
                text
            })
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let Some(text) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        let digit = |byte: u8| char::from(byte).to_digit(16);
        let (pairs, odd) = text.as_bytes().as_chunks::<2>();
        let bytes = pairs
            .iter()
            .map(|&[high, low]| u8::try_from(digit(high)? * 16 + digit(low)?).ok())
            .collect::<Option<Vec<u8>>>();
        match bytes {
            Some(bytes) if odd.is_empty() => Ok(Some(bytes)),
            _ => Err(de::Error::custom("not hexadecimal")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{DefaultHasher, Hash, Hasher};

    use super::*;

    #[test]
    fn the_digest_of_a_path_has_a_key_of_its_own() {
        let path = WinPath::new(r"C:\Users\user\a.exe");
        let mut plain = DefaultHasher::new();
        path.hash(&mut plain);
        assert_ne!(path_digest(&path).get(), plain.finish());
        // The same for any spelling, everywhere in the process.
        let other = WinPath::new(r"c:/users/USER/A.exe");
        let elsewhere = std::thread::spawn(move || path_digest(&other));
        assert_eq!(path_digest(&path), elsewhere.join().unwrap());
    }
}
