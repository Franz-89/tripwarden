//! The Tripwarden window: it shows the views of a [`Driver`] and tells it what the user does. It
//! knows no service, no file and no tray.
#![cfg(windows)]

mod app;
mod driver;
mod gfx;
mod image;
pub mod metrics;
mod painter;
pub mod screen;
pub mod theme;
mod ui;
pub mod view;
mod window;

pub use app::Placement;
pub use driver::{Act, Driver, Mailbox, Waker};
pub use gfx::TextStyle;
pub use image::Image;
pub use painter::Painter;
pub use window::Window;
