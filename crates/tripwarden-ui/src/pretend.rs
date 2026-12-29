//! What an example or a test pretends about the PC, whose settings it may not change. The program
//! itself never calls this. It holds for the thread that says it.
use crate::{metrics::Dpi, theme::Contrast};
use std::cell::Cell;

thread_local! {
    static CONTRAST: Cell<Option<Contrast>> = const { Cell::new(None) };
    static DPI: Cell<Option<Dpi>> = const { Cell::new(None) };
}

/// High contrast is on, with these colours.
pub fn contrast(colors: Contrast) {
    CONTRAST.set(Some(colors));
}

/// Every window is on a screen with these dots per inch.
pub fn dpi(value: u32) {
    DPI.set(Some(Dpi::new(value)));
}

/// A message that somebody sent does not change what Windows answers about the screen, but it does
/// change what is pretended.
pub(crate) fn dpi_changed(value: u32) {
    if dpi_now().is_some() {
        dpi(value);
    }
}

pub(crate) fn contrast_now() -> Option<Contrast> {
    CONTRAST.get()
}

pub(crate) fn dpi_now() -> Option<Dpi> {
    DPI.get()
}
