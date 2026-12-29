//! What the user sees of Tripwarden: the window, which shows the views of a [`Driver`] and tells it
//! what the user does, and the icon beside the clock, which does the same with a [`TrayDriver`].
//! Neither knows the service.
#![cfg(windows)]

mod app;
pub mod args;
pub mod artwork;
mod driver;
mod gfx;
mod image;
pub mod instance;
pub mod metrics;
mod painter;
pub mod preferences;
pub mod screen;
mod stopped;
mod texts;
pub mod theme;
mod tray;
mod ui;
pub mod view;
mod window;

pub use app::Placement;
pub use driver::{Act, Driver, Mailbox, Waker};
pub use gfx::TextStyle;
pub use image::Image;
pub use painter::Painter;
pub use stopped::Stopped;
pub use tray::{Alert, Tray, TrayDriver, TrayHandle, TrayView};
pub use window::Window;
