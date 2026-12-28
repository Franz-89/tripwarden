//! One full check of this PC: how far it has come, shared by the threads that do its parts.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// What a check has examined, and what it could not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckCounts {
    /// Items examined: autostart entries, exclusions, the state of Defender, processes, files.
    pub done: u32,
    /// Items the check is made of; 0 until everything has been listed, then it does not change.
    pub total: u32,
    /// Files whose content was read, part of `done`.
    pub files: u32,
    pub files_unread: u32,
    pub processes_unread: u32,
    /// Autostart entries for which no file to read could be identified.
    pub without_file: u32,
    /// Keys, folders, files and whole sources that could not be listed.
    pub places_unread: u32,
}

/// How a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckEnd {
    /// Everything was listed and every file tried.
    Complete,
    /// It was stopped, or a part of the PC could not be listed.
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckReport {
    pub counts: CheckCounts,
    /// `None` while it goes on.
    pub end: Option<CheckEnd>,
}

/// What listing the PC found, before the files are read.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Listed {
    /// Items examined by listing them.
    pub items: u32,
    pub files: u32,
    pub processes_unread: u32,
    pub without_file: u32,
    pub places_unread: u32,
}

#[derive(Debug, Default)]
pub(crate) struct CheckRun {
    cancelled: AtomicBool,
    listed: AtomicBool,
    total: AtomicU32,
    done: AtomicU32,
    files: AtomicU32,
    files_left: AtomicU32,
    files_unread: AtomicU32,
    processes_unread: AtomicU32,
    without_file: AtomicU32,
    places_unread: AtomicU32,
}

impl CheckRun {
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Set once the check is to be left.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn cancelled(&self) -> &AtomicBool {
        &self.cancelled
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Everything has been listed: from now on the total is known, and files are read.
    pub(crate) fn listed(&self, found: Listed) {
        let total = found
            .items
            .saturating_add(found.files)
            .saturating_add(found.processes_unread)
            .saturating_add(found.without_file)
            .saturating_add(found.places_unread);
        for (counter, value) in [
            (&self.done, found.items),
            (&self.files_left, found.files),
            (&self.processes_unread, found.processes_unread),
            (&self.without_file, found.without_file),
            (&self.places_unread, found.places_unread),
            (&self.total, total),
        ] {
            counter.store(value, Ordering::Release);
        }
        self.listed.store(true, Ordering::Release);
    }

    /// One of the files has been examined, or could not be.
    pub(crate) fn file_done(&self, read: bool) {
        if read {
            self.files.fetch_add(1, Ordering::AcqRel);
            self.done.fetch_add(1, Ordering::AcqRel);
        } else {
            self.files_unread.fetch_add(1, Ordering::AcqRel);
        }
        // Last: whoever sees no file left sees all of them counted.
        self.files_left.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn report(&self) -> CheckReport {
        let load = |counter: &AtomicU32| counter.load(Ordering::Acquire);
        if !self.listed.load(Ordering::Acquire) {
            return CheckReport {
                counts: CheckCounts::default(),
                end: self.is_cancelled().then_some(CheckEnd::Stopped),
            };
        }
        // First: see `file_done`.
        let files_left = load(&self.files_left);
        let counts = CheckCounts {
            done: load(&self.done),
            total: load(&self.total),
            files: load(&self.files),
            files_unread: load(&self.files_unread),
            processes_unread: load(&self.processes_unread),
            without_file: load(&self.without_file),
            places_unread: load(&self.places_unread),
        };
        let end = if self.is_cancelled() {
            Some(CheckEnd::Stopped)
        } else if files_left > 0 {
            None
        } else if counts.places_unread > 0 {
            Some(CheckEnd::Stopped)
        } else {
            Some(CheckEnd::Complete)
        };
        CheckReport { counts, end }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found() -> Listed {
        Listed {
            items: 5,
            files: 3,
            processes_unread: 1,
            without_file: 1,
            places_unread: 0,
        }
    }

    #[test]
    fn the_total_is_known_after_listing_and_progress_only_goes_forward() {
        let run = CheckRun::default();
        assert_eq!(run.report().counts.total, 0);
        assert_eq!(run.report().end, None);

        run.listed(found());
        let mut last = run.report().counts;
        assert_eq!((last.done, last.total), (5, 10));
        for read in [true, false, true] {
            assert_eq!(run.report().end, None);
            run.file_done(read);
            let now = run.report().counts;
            assert!(now.done >= last.done && now.done <= now.total);
            assert_eq!(now.total, last.total);
            last = now;
        }
        assert_eq!(run.report().end, Some(CheckEnd::Complete));
        // What could not be read is never counted as examined.
        assert_eq!((last.done, last.files, last.files_unread), (7, 2, 1));
    }

    #[test]
    fn a_place_that_was_not_listed_or_a_stop_is_not_complete() {
        let run = CheckRun::default();
        run.listed(Listed {
            places_unread: 1,
            ..Listed::default()
        });
        assert_eq!(run.report().end, Some(CheckEnd::Stopped));

        let run = CheckRun::default();
        run.listed(found());
        run.cancel();
        assert_eq!(run.report().end, Some(CheckEnd::Stopped));
    }
}
