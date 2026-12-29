//! What the user can decide, as numbers and fixed words.

use tripwarden_protocol::{IgnoreTarget, Setting};

/// Something that only an administrator may have done, before it is confirmed.
///
/// It names nothing but numbers that the service knows. Positions count from 0, as in the
/// protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Runs these actions of a finding; `revision` is the version the user saw.
    Act {
        finding: u64,
        revision: u64,
        actions: Vec<u32>,
    },
    /// Closes a finding without doing anything.
    Dismiss {
        finding: u64,
        revision: u64,
    },
    /// Never tells again about what a clue of a finding is about.
    Ignore {
        finding: u64,
        revision: u64,
        clue: u32,
        target: IgnoreTarget,
    },
    /// Takes an item out of what is ignored.
    Unignore {
        item: u64,
    },
    /// Undoes these steps of a run.
    Undo {
        run: u64,
        steps: Vec<u32>,
    },
    /// Puts a file back from the quarantine.
    Restore {
        item: u64,
    },
    /// Deletes a file in quarantine for good.
    Delete {
        item: u64,
    },
    Set(Setting),
}
