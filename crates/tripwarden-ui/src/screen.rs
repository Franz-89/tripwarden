//! What is on the screen. [`Layout`] says where everything goes and what can be clicked; it knows
//! no window, so it can be tested with invented text widths.
use crate::{
    TextStyle,
    metrics::{self as m, Point, Rect},
    view::{CardView, Level, List, ListView, Page, PageView, ScreenView, Setting},
};
use std::collections::HashMap;
use windows_core::Result;

mod card;
mod paint;
mod settings;
mod sheet;
mod tabs;
#[cfg(test)]
pub(crate) mod tests;
mod wrap;

pub use card::{Block, ControlPiece, Look};
pub(crate) use settings::shared_reason;
pub use sheet::{Content, Sheet};
use wrap::one_line;

/// Width of a text on one line, in DIPs.
pub trait Measure {
    fn width(&mut self, text: &str, style: TextStyle) -> Result<f32>;
}

/// Something the mouse can click or the keyboard can reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Tab(Page),
    /// The gear.
    Settings,
    /// Leaves a page that is not a tab.
    Back,
    Check,
    StopCheck,
    /// Opens and closes the card.
    Details(u64),
    Button {
        card: u64,
        button: u32,
    },
    /// Opens and closes the informative findings.
    Group,
    /// Opens and closes the findings that are over.
    Closed,
    More(List),
    Choice {
        setting: Setting,
        option: usize,
    },
    Switch(Setting),
    Link(Page),
    Scrollbar,
    /// In the window of a decision.
    Confirm,
    Cancel,
}

impl Target {
    /// On the bars, which do not scroll.
    pub(crate) fn floats(self) -> bool {
        matches!(self, Self::Tab(_) | Self::Settings)
    }
}

/// What changes on the screen without a new layout.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct State {
    /// How far the content is scrolled, in DIPs.
    pub scroll: f32,
    pub hover: Option<Target>,
    /// Held down with the mouse, and the mouse is still over it.
    pub pressed: Option<Target>,
    /// Shown with a ring; `None` until the keyboard is used.
    pub focus: Option<Target>,
    /// Where the pill of the selected tab is while it slides.
    pub lens: Option<Rect>,
    pub opening: Option<Opening>,
    /// A switch whose knob is moving, and where the knob is, from 0 to 1.
    pub knob: Option<(Setting, f32)>,
}

/// A card that is still growing to its size.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Opening {
    pub card: u64,
    /// The height not shown yet, in DIPs.
    pub missing: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    Text,
    Secondary,
    Level(Level),
}

/// One line of text in its place. What does not fit ends with an ellipsis.
#[derive(Clone, Debug)]
pub struct TextPiece {
    pub rect: Rect,
    pub text: String,
    pub style: TextStyle,
    pub ink: Ink,
}

#[derive(Clone, Debug)]
pub struct TabPiece {
    pub page: Page,
    pub rect: Rect,
    pub label: TextPiece,
    pub badge: Option<TextPiece>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bar {
    pub track: Rect,
    pub thumb: Rect,
}

/// Everything on the screen, in DIPs.
#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub width: f32,
    pub height: f32,
    pub tabs: Vec<TabPiece>,
    /// `None` on a page that is not a tab.
    pub selected_tab: Option<usize>,
    /// The capsule around the tabs.
    pub capsule: Rect,
    pub gear: Rect,
    pub footer: Rect,
    pub footer_text: Option<TextPiece>,
    /// Where the content is not covered by the floating bars.
    pub viewport: Rect,
    /// The content from top to bottom; it scrolls.
    pub blocks: Vec<Block>,
    pub max_scroll: f32,
    column: Column,
}

/// What the lines of every card depend on.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Column {
    left: f32,
    right: f32,
    indent: f32,
}

/// From the top bar to the first card.
const CONTENT_TOP: f32 = 4.0;
/// Settings are easier to read when the control is near its words.
const SETTINGS_WIDTH: f32 = 760.0;

/// Stacks the blocks, taking the unchanged cards from the layout before.
struct Stack<'a> {
    cards: card::Cards<'a>,
    known: HashMap<u64, (&'a CardView, Block)>,
    blocks: Vec<Block>,
    y: f32,
}

impl Stack<'_> {
    fn place(&mut self, mut block: Block) {
        block.top = self.y;
        self.y += block.rect.bottom + m::GAP;
        self.blocks.push(block);
    }

    fn list(&mut self, view: &ListView, list: List) -> Result<()> {
        if let Some(note) = &view.note {
            let block = self.cards.message(note)?;
            self.place(block);
        }
        for card in &view.cards {
            let block = match self.known.remove(&card.id) {
                Some((before, block)) if before == card => block,
                _ => self.cards.card(card)?,
            };
            self.place(block);
        }
        if let Some(more) = &view.more {
            let block = self.cards.more(more, list)?;
            self.place(block);
        }
        Ok(())
    }
}

impl Layout {
    /// `before` is the last layout and what it showed, measured by the same `measure`: the cards
    /// that did not change are moved out of it.
    pub fn new(
        view: &ScreenView,
        width: f32,
        height: f32,
        measure: &mut dyn Measure,
        before: Option<(&ScreenView, &mut Layout)>,
    ) -> Result<Self> {
        let top = (m::TOP - m::CAPSULE) / 2.0;
        let (left, right) = (m::EDGE, (width - m::EDGE).max(m::EDGE));
        let gear = Rect::new(right - m::CAPSULE, top, right, top + m::CAPSULE);
        let selected_tab = view
            .tabs
            .iter()
            .position(|tab| tab.page == view.page.page());
        let limit = gear.left - m::GAP - m::LENS_PAD;
        let tabs = tabs::tabs(&view.tabs, selected_tab, limit, measure)?;
        let end = tabs.last().map_or(left, |tab| tab.rect.right + m::LENS_PAD);
        let capsule = Rect::new(left, top, end, top + m::CAPSULE);

        let viewport = Rect::new(0.0, m::TOP, width, (height - m::STATUS).max(m::TOP));
        let footer = Rect::new(left, viewport.bottom + 4.0, right, viewport.bottom + 30.0);
        let footer_text = Some(TextPiece {
            rect: footer.inset(m::STATUS_INSET, 0.0),
            text: one_line(&view.footer),
            style: TextStyle::TabularBody,
            ink: Ink::Secondary,
        });

        let column = column(&view.page, left, right);
        let mut known = HashMap::new();
        if let Some((old, layout)) = before
            && layout.column == column
            && old.page.page() == view.page.page()
        {
            let views: HashMap<_, _> = old.page.cards().map(|card| (card.id, card)).collect();
            for block in std::mem::take(&mut layout.blocks) {
                if let Some(id) = block.card
                    && let Some(&view) = views.get(&id)
                {
                    known.insert(id, (view, block));
                }
            }
        }
        let mut stack = Stack {
            cards: card::Cards {
                left: column.left,
                right: column.right,
                indent: column.indent,
                measure,
            },
            known,
            blocks: Vec::new(),
            y: viewport.top + CONTENT_TOP,
        };
        match &view.page {
            PageView::Findings(view) => {
                let block = stack.cards.status(&view.status)?;
                stack.place(block);
                stack.list(&view.list, List::Findings)?;
                for (group, target, list) in [
                    (&view.informative, Target::Group, List::Informative),
                    (&view.closed, Target::Closed, List::Closed),
                ] {
                    let Some(group) = group else {
                        continue;
                    };
                    let block = stack.cards.group(group, target)?;
                    stack.place(block);
                    if let Some(open) = &group.open {
                        stack.list(open, list)?;
                    }
                }
            }
            PageView::History(list) => stack.list(list, List::History)?,
            PageView::Quarantine(list) => stack.list(list, List::Quarantine)?,
            PageView::Ignored(header, list) => {
                let block = stack.cards.header(header)?;
                stack.place(block);
                stack.list(list, List::Ignored)?;
            }
            PageView::Settings(view) => {
                let block = stack.cards.header(&view.header)?;
                stack.place(block);
                for group in &view.groups {
                    let block = stack.cards.settings(group)?;
                    stack.place(block);
                }
                for note in &view.notes {
                    let block = stack.cards.note(note)?;
                    stack.place(block);
                }
            }
        }
        Ok(Self {
            width,
            height,
            tabs,
            selected_tab,
            capsule,
            gear,
            footer,
            footer_text,
            viewport,
            max_scroll: (stack.y - viewport.bottom).max(0.0),
            blocks: stack.blocks,
            column,
        })
    }

    pub fn clamp_scroll(&self, scroll: f32) -> f32 {
        scroll.clamp(0.0, self.max_scroll)
    }

    pub fn scrollbar(&self, scroll: f32) -> Option<Bar> {
        let track = Rect {
            left: self.viewport.right - m::SCROLL_HOVER,
            ..self.viewport
        };
        let length = track.height();
        if self.max_scroll <= 0.0 || length <= 0.0 {
            return None;
        }
        let shown =
            (length * length / (length + self.max_scroll)).clamp(m::MIN_THUMB.min(length), length);
        let top = track.top + (length - shown) * (self.clamp_scroll(scroll) / self.max_scroll);
        let thumb = Rect {
            top,
            bottom: top + shown,
            ..track
        };
        Some(Bar { track, thumb })
    }

    /// The scroll that puts the top of the thumb at `top`.
    pub fn scroll_at(&self, top: f32) -> f32 {
        let Some(bar) = self.scrollbar(0.0) else {
            return 0.0;
        };
        let travel = bar.track.height() - bar.thumb.height();
        if travel <= 0.0 {
            return 0.0;
        }
        self.clamp_scroll((top - bar.track.top) / travel * self.max_scroll)
    }

    /// The blocks and where each one is now.
    fn placed<'a>(&'a self, state: &State) -> impl Iterator<Item = (&'a Block, Rect)> + use<'a> {
        let mut up = self.clamp_scroll(state.scroll);
        let opening = state.opening;
        self.blocks.iter().map(move |block| {
            let mut rect = block.rect.down(block.top - up);
            if let Some(opening) = opening
                && block.card == Some(opening.card)
            {
                rect.bottom -= opening.missing;
                up += opening.missing;
            }
            (block, rect)
        })
    }

    /// Every control in reading order, where it is now, and whether it can be used.
    pub fn controls(&self, state: &State) -> Vec<(Target, Rect, bool)> {
        let mut controls = self.bar_controls();
        for (block, place) in self.placed(state) {
            controls.extend(block.target.map(|target| (target, place, true)));
            controls.extend(block.controls.iter().map(|control| {
                let rect = control.rect.down(place.top);
                (control.target, rect, control.enabled)
            }));
        }
        controls
    }

    fn bar_controls(&self) -> Vec<(Target, Rect, bool)> {
        let tabs = self.tabs.iter();
        tabs.map(|tab| (Target::Tab(tab.page), tab.rect, true))
            .chain([(Target::Settings, self.gear, true)])
            .collect()
    }

    pub fn hit(&self, point: Point, state: &State) -> Option<Target> {
        if !self.viewport.contains(point) {
            let mut bar = self.bar_controls().into_iter();
            return bar
                .find(|(_, rect, _)| rect.contains(point))
                .map(|(target, ..)| target);
        }
        if let Some(bar) = self.scrollbar(state.scroll)
            && bar.track.contains(point)
        {
            return Some(Target::Scrollbar);
        }
        let (block, place) = self
            .placed(state)
            .find(|(_, place)| place.contains(point))?;
        let inside = |control: &&ControlPiece| {
            control.enabled && control.area.down(place.top).contains(point)
        };
        let control = block.controls.iter().find(inside);
        control.map(|control| control.target).or(block.target)
    }
}

fn column(page: &PageView, left: f32, right: f32) -> Column {
    let dots = match page {
        PageView::Findings(_) => true,
        _ => page.cards().any(|card| card.mark.is_some()),
    };
    let spare = match page {
        PageView::Settings(_) => ((right - left - SETTINGS_WIDTH) / 2.0).max(0.0).floor(),
        _ => 0.0,
    };
    Column {
        left: left + spare,
        right: right - spare,
        indent: if dots { card::DOT_INDENT } else { 0.0 },
    }
}
