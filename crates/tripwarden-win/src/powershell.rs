//! PowerShell script blocks, put back together from the records that carry their parts.
//! The text is only handed to the caller: it is never logged or shown.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::time::Duration;

use tripwarden_core::Timestamp;

use crate::event_log::LogRecord;

/// The channels that log script blocks; the one of PowerShell 7 exists only when installed.
pub const CHANNELS: [&str; 2] = [
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
];
/// The event that carries one part of a script block.
pub const SCRIPT_BLOCK_ID: u32 = 4104;
/// Most text kept of one script block.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// How long an incomplete block waits after its last new part.
const HOLD: Duration = Duration::from_secs(5);
/// Most blocks waiting for parts, and most text they hold together.
const MAX_PENDING: usize = 256;
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
/// Highest part number kept; 64 KB of text need only a handful of parts.
const MAX_PARTS: u32 = 1024;
/// Longest block identifier; PowerShell writes a GUID.
const MAX_ID_BYTES: usize = 128;
/// Delivered blocks remembered, so that a repeated part does not start them again.
const REMEMBERED: usize = 256;

/// The text of a script block, whole or in part.
#[derive(Clone, PartialEq, Eq)]
pub struct ScriptBlock {
    /// Time of its earliest record.
    pub at: Timestamp,
    /// The process that ran it.
    pub pid: u32,
    pub text: String,
    /// Parts are missing or the text was cut.
    pub truncated: bool,
}

/// Shows the length of the text, never the text.
impl fmt::Debug for ScriptBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptBlock")
            .field("at", &self.at)
            .field("pid", &self.pid)
            .field("bytes", &self.text.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

type Key = (u32, String);

struct Pending {
    at: Timestamp,
    total: u32,
    /// By part number; a part past the limit is kept empty, to know that it came.
    parts: BTreeMap<u32, String>,
    bytes: usize,
    /// The first part whose text was cut; nothing after it is kept.
    cut: Option<u32>,
    /// When the last new part came.
    last: Duration,
}

impl Pending {
    fn add(&mut self, number: u32, text: &str) {
        let kept = if self.cut.is_some_and(|cut| number > cut) {
            ""
        } else {
            prefix(text, MAX_TEXT_BYTES)
        };
        if kept.len() < text.len() && self.cut.is_none_or(|cut| number < cut) {
            self.cut = Some(number);
        }
        self.bytes += kept.len();
        self.parts.insert(number, kept.to_owned());
        // The beginning of the script is what stays: trim from the last part backwards.
        while self.bytes > MAX_TEXT_BYTES {
            let Some((&number, part)) = self.parts.iter_mut().rev().find(|(_, p)| !p.is_empty())
            else {
                break;
            };
            let before = part.len();
            let keep = prefix(part, before.saturating_sub(self.bytes - MAX_TEXT_BYTES)).len();
            part.truncate(keep);
            part.shrink_to_fit();
            self.bytes -= before - keep;
            self.cut = Some(self.cut.map_or(number, |cut| cut.min(number)));
        }
    }

    fn block(self, pid: u32) -> ScriptBlock {
        let complete = self.parts.len() as u64 == u64::from(self.total);
        let last = self.cut.unwrap_or(u32::MAX);
        let text: String = self.parts.range(..=last).map(|(_, p)| p.as_str()).collect();
        ScriptBlock {
            at: self.at,
            pid,
            text,
            truncated: !complete || self.cut.is_some(),
        }
    }
}

/// The longest start of `text` of at most `limit` bytes that does not cut a character.
fn prefix(text: &str, limit: usize) -> &str {
    &text[..text.floor_char_boundary(limit)]
}

/// Puts script blocks back together. Times are those of a clock the caller chooses, the same
/// for every call. Memory is bounded: when there is no room the oldest block is delivered early.
#[derive(Default)]
pub struct ScriptAssembler {
    pending: HashMap<Key, Pending>,
    bytes: usize,
    done: VecDeque<Key>,
}

impl ScriptAssembler {
    /// Takes one record, adding to `out` the blocks it completes or pushes out. Records that are
    /// not a sensible part of a script block are ignored.
    pub fn push(&mut self, record: &LogRecord, now: Duration, out: &mut Vec<ScriptBlock>) {
        if record.id != SCRIPT_BLOCK_ID {
            return;
        }
        let number = |name| record.field(name).and_then(|v| v.parse::<u32>().ok());
        let (Some(number), Some(total), Some(id), Some(text)) = (
            number("MessageNumber"),
            number("MessageTotal"),
            record.field("ScriptBlockId"),
            record.field("ScriptBlockText"),
        ) else {
            return;
        };
        if number == 0 || number > total || id.is_empty() || id.len() > MAX_ID_BYTES {
            return;
        }
        if total == 1 {
            let kept = prefix(text, MAX_TEXT_BYTES);
            out.push(ScriptBlock {
                at: record.at,
                pid: record.pid,
                text: kept.to_owned(),
                truncated: kept.len() < text.len(),
            });
            return;
        }
        let key = (record.pid, id.to_owned());
        if self.done.contains(&key) {
            return;
        }
        let pending = self.pending.entry(key.clone()).or_insert_with(|| Pending {
            at: record.at,
            total,
            parts: BTreeMap::new(),
            bytes: 0,
            cut: None,
            last: now,
        });
        // A part past the limit is not kept: the block is then delivered as incomplete.
        if number <= pending.total.min(MAX_PARTS) && !pending.parts.contains_key(&number) {
            pending.at = pending.at.min(record.at);
            pending.last = now;
            let before = pending.bytes;
            pending.add(number, text);
            self.bytes = self.bytes - before + pending.bytes;
        }
        if pending.parts.len() as u64 == u64::from(pending.total) {
            self.deliver(&key, out);
        }
        while self.pending.len() > MAX_PENDING || self.bytes > MAX_PENDING_BYTES {
            let oldest = self.pending.iter().min_by_key(|(_, p)| p.last);
            let Some(oldest) = oldest.map(|(key, _)| key.clone()) else {
                break;
            };
            self.deliver(&oldest, out);
        }
    }

    /// Adds to `out` the incomplete blocks that have waited long enough.
    pub fn expire(&mut self, now: Duration, out: &mut Vec<ScriptBlock>) {
        let mut expired: Vec<(Duration, Key)> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.last) >= HOLD)
            .map(|(key, p)| (p.last, key.clone()))
            .collect();
        expired.sort();
        for (_, key) in expired {
            self.deliver(&key, out);
        }
    }

    fn deliver(&mut self, key: &Key, out: &mut Vec<ScriptBlock>) {
        if let Some(pending) = self.pending.remove(key) {
            self.bytes -= pending.bytes;
            out.push(pending.block(key.0));
            // Parts that come late, whether it was whole or not, do not start it again.
            if self.done.len() == REMEMBERED {
                self.done.pop_front();
            }
            self.done.push_back(key.clone());
        }
    }
}
