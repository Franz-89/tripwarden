//! The core of the Tripwarden service: what the rules find is saved, compared with what is
//! already known and told to the user.
//!
//! [`Core`] is used by one thread. What must be done outside comes back as a list of [`Output`];
//! what a program asks of the service is answered by [`Core::handle`]. The core never waits for
//! the PC: what an administrator wants done there comes out as a [`Job`], which may run on
//! another thread, and its result goes back to [`Core::job_done`]; meanwhile events and requests
//! go on. Every action is written down before it runs, so an interruption leaves it in the
//! history as half done, and nothing is repeated on its own.
//!
//! A new version of a finding that adds only details to one of less than a minute ago, as another
//! process of the same program, waits until the minute has passed, somebody asks for the finding,
//! or the service ends. Meanwhile everybody sees the last version saved. [`Core::tick`] is what
//! ends the wait.
//!
//! ```
//! use tripwarden_core::{Event, EventKind, ExclusionKind, Change, Timestamp};
//! use tripwarden_rules::SystemFolders;
//! use tripwarden_service::{Core, CoreConfig, Output};
//!
//! # let dir = tempfile::tempdir().unwrap();
//! let config = CoreConfig {
//!     dir: dir.path().to_owned(),
//!     folders: SystemFolders::default(),
//!     separators: Vec::new(),
//! };
//! let now = Timestamp(1_800_000_000_000);
//! let (mut core, _settings) = Core::open(config, now)?;
//! let event = Event {
//!     at: now,
//!     kind: EventKind::DefenderExclusion {
//!         change: Change::Added,
//!         kind: ExclusionKind::Path,
//!         value: r"C:\".into(),
//!         suspects: Vec::new(),
//!     },
//! };
//! let outputs = core.observe(&event, now);
//! assert!(outputs.iter().any(|output| matches!(output, Output::Notify { .. })));
//! assert!(core.close(now));
//! # Ok::<(), tripwarden_service::OpenError>(())
//! ```

//!
//! Doing what the core asks for, for a caller that has nothing better to do meanwhile:
//!
//! ```
//! use tripwarden_actions::System;
//! use tripwarden_core::Timestamp;
//! use tripwarden_service::{Core, Output};
//!
//! fn act(core: &mut Core, outputs: Vec<Output>, system: &mut impl System, now: Timestamp) {
//!     let mut outputs = std::collections::VecDeque::from(outputs);
//!     while let Some(output) = outputs.pop_front() {
//!         match output {
//!             Output::Job(job) => outputs.extend(core.job_done(job.run(system), now)),
//!             Output::Answer { request, response } => println!("{request}: {response:?}"),
//!             _ => {}
//!         }
//!     }
//! }
//! ```

#![forbid(unsafe_code)]

mod actions;
mod analysis;
mod archive;
mod check;
#[cfg(test)]
mod check_tests;
mod clock;
mod core;
mod digest;
mod facts;
mod findings;
mod flood;
mod history;
mod ignore;
mod inventory;
mod jobs;
mod lines;
mod notify;
mod pace;
mod places;
mod proxies;
mod requests;
mod scan;
mod versions;

pub use core::{CheckProgress, Core, CoreConfig, OpenError, Output, Reading};
pub use jobs::{Job, JobResult, Reply};
pub use scan::{MAX_ASKED, QUEUE_PATIENCE, READING_PATIENCE};
pub use tripwarden_store::Place;

#[cfg(test)]
mod action_tests;
#[cfg(test)]
mod analysis_tests;
#[cfg(test)]
mod dismiss_tests;
#[cfg(test)]
mod flood_tests;
#[cfg(test)]
mod news_tests;
#[cfg(test)]
mod pace_tests;
#[cfg(test)]
mod places_tests;
#[cfg(test)]
mod proxy_tests;
#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod room_tests;
#[cfg(test)]
mod scan_tests;
#[cfg(test)]
mod tests;
