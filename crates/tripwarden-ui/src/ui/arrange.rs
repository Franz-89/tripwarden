//! A new layout under the eyes of the user: what they look at stays where it is.
use super::Ui;
use crate::{
    screen::{Layout, Measure, Target},
    view::{PageView, ScreenView, Setting, SettingControl},
};
use std::time::Instant;
use windows_core::Result;

/// The blocks from the one the user looks at down, and where that one is.
struct Anchor {
    keys: Vec<(Option<u64>, Option<Target>)>,
    top: f32,
}

impl Ui {
    pub(super) fn card_height(&self, card: u64) -> Option<f32> {
        let mut blocks = self.layout.blocks.iter();
        blocks
            .find(|block| block.card == Some(card))
            .map(|block| block.rect.height())
    }

    /// A card that has details in `view` and has none now, with its present height.
    pub(super) fn opened(&self, view: &ScreenView) -> Option<(u64, f32)> {
        let mut open = view.page.cards().filter(|card| card.details.is_some());
        let card = open.find(|new| {
            let mut cards = self.view.page.cards();
            cards.any(|old| old.id == new.id && old.details.is_none())
        })?;
        Some((card.id, self.card_height(card.id)?))
    }

    pub(super) fn flipped(&self, view: &ScreenView) -> Option<(Setting, bool)> {
        let before: Vec<_> = switches(&self.view).collect();
        let mut after = switches(view);
        after.find(|(setting, on)| before.contains(&(*setting, !on)))
    }

    /// Lays out the present view, or a new one, and keeps what the user looks at where it is.
    pub(super) fn arrange(
        &mut self,
        view: Option<ScreenView>,
        measure: &mut dyn Measure,
        (width, height): (f32, f32),
        now: Instant,
    ) -> Result<()> {
        let under = self.under();
        let anchor = self.anchor();
        let place = self.focus.and_then(|focus| self.position(focus));
        let layout = Layout::new(
            view.as_ref().unwrap_or(&self.view),
            width,
            height,
            measure,
            Some((&self.view, &mut self.layout)),
        )?;
        self.layout = layout;
        self.generation += 1;
        if let Some(view) = view {
            self.view = view;
        }
        self.redraw();
        if let Some(anchor) = anchor {
            let mut blocks = anchor.keys.iter().filter_map(|&key| {
                let mut blocks = self.layout.blocks.iter();
                blocks.find(|block| (block.card, block.target) == key)
            });
            if let Some(block) = blocks.next() {
                self.state.scroll += block.top - anchor.top;
            }
        }
        self.state.scroll = self.layout.clamp_scroll(self.state.scroll);
        if let (Some(focus), Some(place)) = (self.focus, place)
            && self.position(focus).is_none()
        {
            self.focus = self.nearest(focus, place);
            self.moved = Some(now);
        }
        if self.state.focus.is_some() {
            self.state.focus = self.focus;
        }
        self.hover();
        if self.under() != under {
            self.moved = Some(now);
        }
        Ok(())
    }

    fn anchor(&self) -> Option<Anchor> {
        let blocks = &self.layout.blocks;
        let holds = |target: Target| {
            blocks.iter().position(|block| {
                block.target == Some(target)
                    || block.controls.iter().any(|piece| piece.target == target)
            })
        };
        let scroll = self.state.scroll;
        let pointed = self.pointer.and_then(|point| {
            let inside = self.layout.viewport.contains(point);
            let y = point.y + scroll;
            let at = |top: f32, height: f32| inside && y >= top && y < top + height;
            blocks
                .iter()
                .position(|block| at(block.top, block.rect.height()))
        });
        let movable = |index: &usize| {
            let block = &blocks[*index];
            block.card.is_some() || block.target.is_some()
        };
        let focused = self.state.focus.and_then(holds);
        let index = focused.filter(movable).or(pointed.filter(movable));
        let index = index.or_else(|| {
            let top = self.layout.viewport.top + scroll;
            let shown = |index: &usize| {
                let block = &blocks[*index];
                block.top + block.rect.height() > top
            };
            let mut all = 0..blocks.len();
            // At the top, what is new pushes the rest down.
            (scroll > 0.0).then(|| all.find(|index| movable(index) && shown(index)))?
        })?;
        Some(Anchor {
            keys: blocks[index..]
                .iter()
                .map(|block| (block.card, block.target))
                .filter(|key| *key != (None, None))
                .collect(),
            top: blocks[index].top,
        })
    }

    pub(super) fn position(&self, target: Target) -> Option<usize> {
        let mut controls = self.layout.controls(&self.state).into_iter();
        controls.position(|(other, ..)| other == target)
    }

    /// The control that takes the focus of one that is gone: in the same card if there is one,
    /// or in the same place.
    fn nearest(&self, gone: Target, place: usize) -> Option<Target> {
        if let Target::Details(card) | Target::Button { card, .. } = gone {
            let mut blocks = self.layout.blocks.iter();
            let block = blocks.find(|block| block.card == Some(card));
            let mut controls = block.into_iter().flat_map(|block| &block.controls);
            if let Some(control) = controls.find(|control| control.enabled) {
                return Some(control.target);
            }
        }
        let controls = self.layout.controls(&self.state);
        let (before, after) = controls.split_at(place.min(controls.len()));
        let mut order = after.iter().chain(before.iter().rev());
        order
            .find(|(_, _, enabled)| *enabled)
            .map(|(target, ..)| *target)
    }
}

/// The switches of the settings page and how they are.
pub(super) fn switches(view: &ScreenView) -> impl Iterator<Item = (Setting, bool)> {
    let groups = match &view.page {
        PageView::Settings(view) => view.groups.as_slice(),
        _ => &[],
    };
    let rows = groups.iter().flat_map(|group| &group.rows);
    rows.filter_map(|row| match row.control {
        SettingControl::Switch { setting, on } => Some((setting, on)),
        _ => None,
    })
}
