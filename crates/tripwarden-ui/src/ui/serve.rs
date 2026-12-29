//! What a screen reader does in the place of the mouse and of the keyboard.
use super::{Around, Ui};
use crate::{screen::Target, uia::Act};
use windows_core::Result;

impl Ui {
    /// A reader does it for the user, who chose the thing by its name: what is under the mouse
    /// has no part in it.
    pub(crate) fn serve(&mut self, act: Act, around: &mut Around<'_>) -> Result<()> {
        match act {
            Act::Scroll(scroll) => self.scroll_by(scroll - self.state.scroll),
            Act::Focus(target) if self.usable(target) => {
                self.wanted = None;
                self.focus_on(target);
            }
            Act::Open(target, open) if self.is_open(target) == open => {}
            Act::Press(target) | Act::Open(target, _) if self.usable(target) => {
                self.wanted = None;
                self.focus = Some(target);
                self.state.focus = self.state.focus.and(self.focus);
                self.activate(target, around)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn is_open(&self, target: Target) -> bool {
        let mut blocks = self.layout.blocks.iter();
        match target {
            Target::Details(card) => {
                let mut cards = self.view.page.cards();
                cards.any(|view| view.id == card && view.details.is_some())
            }
            _ => blocks.any(|block| {
                block.target == Some(target) && block.chevron.is_some_and(|(_, open)| open)
            }),
        }
    }

    pub(super) fn usable(&self, target: Target) -> bool {
        let mut controls = self.layout.controls(&self.state).into_iter();
        controls.any(|(other, _, enabled)| other == target && enabled)
    }
}
