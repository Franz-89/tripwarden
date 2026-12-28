//! Rules engine for Tripwarden: turns events into findings.
//!
//! [`RulesEngine`] applies the rules to the events it observes, joins the clues that belong together
//! and grades the result. It never reads a clock, a file or the network.

mod actions;
mod definitions;
mod engine;
mod places;
mod size;
mod tables;

pub use actions::names_setting;
pub use definitions::SystemFolders;
pub use engine::{Config, Limit, Limits, RulesEngine, is_excerpt, may_be_excerpt};
pub use places::{browser_of, hosts_entry_matters, hosts_entry_site, shortcut_reason};
