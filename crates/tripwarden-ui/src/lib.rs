//! The Tripwarden window. For now the Findings screen, drawn into memory: no window, no tray, no
//! connection to the service.
#![cfg(windows)]

mod gfx;
mod image;
pub mod metrics;
mod painter;
pub mod screen;
pub mod theme;
pub mod view;

pub use gfx::TextStyle;
pub use image::Image;
pub use painter::{Painter, Scene};
