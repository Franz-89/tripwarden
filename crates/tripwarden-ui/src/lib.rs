//! What the user sees of Tripwarden: the window, which shows the views of a [`Driver`] and tells it
//! what the user does, and the icon beside the clock, which does the same with a [`TrayDriver`].
//! Neither knows the service: [`Live`], which drives both, does. A decision is asked for by
//! [`decide`], in a process of its own.
#![cfg(windows)]

mod app;
pub mod args;
pub mod artwork;
mod ask;
pub mod decide;
mod driver;
mod gfx;
mod image;
pub mod instance;
mod link;
mod live;
pub mod metrics;
mod painter;
pub mod preferences;
#[doc(hidden)]
pub mod pretend;
#[cfg(test)]
#[path = "../examples/pretended/mod.rs"]
mod pretended;
mod reader;
pub mod screen;
pub mod theme;
mod tray;
mod ui;
mod uia;
mod window;

pub use app::Placement;
pub use ask::Asker;
pub use driver::{Driver, Mailbox, Waker};
pub use gfx::TextStyle;
pub use image::Image;
pub use link::Service;
pub use live::Live;
pub use painter::Painter;
pub use tray::{Tray, TrayDriver, TrayHandle};
/// What is shown and what the user can do.
pub use tripwarden_view as view;
pub use window::Window;
